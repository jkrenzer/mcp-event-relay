"""Opt-in websockets transport for the read-only HA subscription."""
import ssl
from threading import get_ident
from urllib.parse import urlsplit

from .core import MAX_BODY
from .source_ha import HAEventSubscription


SUPERVISOR_HA_WS = "ws://homeassistant:8123/api/websocket"


def verified_tls(context=None):
    context = ssl.create_default_context() if context is None else context
    if (not isinstance(context, ssl.SSLContext) or context.verify_mode != ssl.CERT_REQUIRED
            or not context.check_hostname):
        raise ValueError("verified TLS is required")
    return context


class _WebSocketPort:
    def __init__(self, connection, closed_error):
        self._connection = connection
        self._closed_error = closed_error
        self._thread = get_ident()

    def _invoke(self, method, *args, **kwargs):
        if get_ident() != self._thread:
            raise RuntimeError("HA transport requires one caller thread")
        try:
            return method(*args, **kwargs)
        except self._closed_error:
            raise EOFError("HA WebSocket closed") from None

    def recv(self, timeout):
        return self._invoke(self._connection.recv, timeout=timeout)

    def send(self, message):
        return self._invoke(self._connection.send, message)

    def close(self):
        try:
            self._invoke(self._connection.close)
        except EOFError:
            pass


def validate_ha_url(approved_url):
    if (type(approved_url) is not str or len(approved_url) > 512 or not approved_url.isascii()
            or any(ord(char) < 33 or char == "\\" for char in approved_url)):
        raise ValueError("invalid approved HA endpoint")
    url = urlsplit(approved_url)
    if (url.scheme != "wss" and approved_url != SUPERVISOR_HA_WS or not url.hostname or url.path != "/api/websocket"
            or url.username is not None or url.query or url.fragment):
        raise ValueError("approved HA WebSocket endpoint required")
    if url.port is not None and not 1 <= url.port <= 65535:
        raise ValueError("invalid HA port")
    return url


def open_ha_subscription(approved_url, token, *, tls_context=None, connect=None, closed_error=None,
                         allowlist=None, source_name="homeassistant"):
    """Use Supervisor DNS or one explicitly approved WSS endpoint."""
    url = validate_ha_url(approved_url)
    if (type(token) is not str or not 1 <= len(token) <= 1024
            or not token.isascii() or any(not 33 <= ord(char) <= 126 for char in token)):
        raise ValueError("invalid HA runtime token")
    if allowlist is not None and not allowlist.subscriptions():
        return None
    tls = {"ssl": verified_tls(tls_context)} if url.scheme == "wss" else {}
    if connect is None:
        from websockets.exceptions import ConnectionClosed
        from websockets.sync.client import connect

        closed_error = ConnectionClosed
    port = _WebSocketPort(connect(approved_url, **tls, proxy=None, compression=None,
                                 open_timeout=2, close_timeout=1, max_size=MAX_BODY,
                                 max_queue=4), closed_error or EOFError)
    return HAEventSubscription(port, token, allowlist=allowlist, source_name=source_name)
