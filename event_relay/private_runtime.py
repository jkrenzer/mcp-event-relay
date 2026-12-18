"""Loopback-only MCP runtime and direct HTTPS primitives for the canary."""
from contextlib import contextmanager, ExitStack
from http.client import HTTPException, HTTPSConnection
from http.server import HTTPServer
from ipaddress import ip_address
from queue import Empty, Queue
import socket
import ssl
from threading import Lock, Thread, Timer
from time import monotonic

from .callback_policy import CallbackFailure, CallbackPolicy, is_public_unicast
from .core import MAX_BODY, Relay
from .mcp_test import EventEndpoint, handler_for


def remaining(deadline):
    seconds = deadline - monotonic()
    if seconds <= 0:
        raise TimeoutError("callback deadline exceeded")
    return seconds


class BoundedResolver:
    """Keep at most one OS resolver call outstanding per runtime."""

    def __init__(self):
        self._active = Lock()

    def __call__(self, host, *, deadline):
        remaining(deadline)
        if not self._active.acquire(blocking=False):
            raise OSError("callback resolver busy")
        answers = Queue(maxsize=1)

        def lookup():
            try:
                rows = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM,
                                          proto=socket.IPPROTO_TCP)
                answers.put(tuple(dict.fromkeys(row[4][0] for row in rows)))
            except OSError as exc:
                answers.put(exc)
            finally:
                self._active.release()

        try:
            Thread(target=lookup, daemon=True).start()
        except RuntimeError:
            self._active.release()
            raise
        try:
            result = answers.get(timeout=remaining(deadline))
        except Empty:
            raise TimeoutError("callback resolution deadline exceeded") from None
        if isinstance(result, OSError):
            raise OSError("callback resolution failed") from None
        return result


def _interrupt(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def _dial(sock, address):
    endpoint = (address, 443, 0, 0) if sock.family == socket.AF_INET6 else (address, 443)
    sock.connect(endpoint)


def send_https(host, address, target, body, headers, *, deadline, max_response):
    """Use stdlib HTTP and verified TLS over the already checked numeric peer."""
    peer = ip_address(address)
    if not is_public_unicast(peer):
        raise OSError("callback address rejected")
    if not 0 <= max_response <= MAX_BODY:
        raise ValueError("invalid response bound")
    context = ssl.create_default_context()
    with ExitStack() as cleanup:
        family = socket.AF_INET if peer.version == 4 else socket.AF_INET6
        raw = cleanup.enter_context(socket.socket(family, socket.SOCK_STREAM))
        raw.settimeout(remaining(deadline))
        try:
            _dial(raw, str(peer))
        except TimeoutError:
            raise CallbackFailure("connect_timeout") from None
        except OSError:
            raise CallbackFailure("connect_failed") from None
        # Keep a duplicate FD so expiry interrupts TLS handshake, headers and
        # body even after SSL has taken ownership of the original socket.
        interrupt_socket = cleanup.enter_context(raw.dup())
        timer = Timer(remaining(deadline), _interrupt, (interrupt_socket,))
        timer.daemon = True
        timer.start()

        def stop_timer():
            timer.cancel()
            timer.join()

        cleanup.callback(stop_timer)
        raw.settimeout(remaining(deadline))
        try:
            tls = cleanup.enter_context(context.wrap_socket(raw, server_hostname=host))
        except ssl.SSLCertVerificationError:
            raise CallbackFailure("tls_verification_failed") from None
        except ssl.SSLError:
            raise CallbackFailure("tls_handshake_failed") from None
        tls.settimeout(remaining(deadline))
        connection = HTTPSConnection(host, 443, context=context)
        connection.sock = tls
        cleanup.callback(connection.close)
        try:
            connection.request("POST", target, body=body, headers=headers)
            with connection.getresponse() as response:
                if not 200 <= response.status < 300:
                    reason = "redirect_rejected" if 300 <= response.status < 400 else f"http_status_{response.status // 100}xx"
                    raise CallbackFailure(reason)
                if response.length is not None and response.length > max_response:
                    raise OSError("callback response too large")
                data = response.read(max_response + 1)
                if len(data) > max_response:
                    raise OSError("callback response too large")
                remaining(deadline)
                return response.status, data
        except HTTPException:
            raise OSError("invalid callback response") from None


@contextmanager
def private_runtime(path, bearer, producer_token, *, oauth=None, approved_callback=None, port=0,
                   bind_source=None, approved_callbacks=(), callback_resolver=None, callback_sender=None,
                   webhook_sources=None):
    """Own state and serve one request at a time on the caller's thread.

    Call server.handle_request() and relay.tick() on that same thread.
    No callback capability exists unless an approved URL is supplied.
    """
    callback = None
    if approved_callback is not None or approved_callbacks:
        callback = CallbackPolicy(approved_callback, approved_urls=approved_callbacks,
                                  resolve=callback_resolver or BoundedResolver(),
                                  send=callback_sender or send_https)
    endpoint = EventEndpoint(path, bearer, oauth=oauth, approved_url=approved_callback,
                             approved_urls=approved_callbacks, callback_transport=callback)
    endpoint.remove_unapproved_callbacks()
    try:
        if bind_source is not None:
            bind_source(endpoint)
        relay = Relay(producer_token, endpoint)
        with HTTPServer(("127.0.0.1", port), handler_for(endpoint, webhook_sources)) as server:
            server.timeout = 0.25
            yield server, relay
    finally:
        endpoint.db.close()
