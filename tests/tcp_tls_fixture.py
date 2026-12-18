"""Opt-in real loopback fixture. Run only inside the isolated synthetic service."""
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import ssl
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic, sleep
import unittest
from unittest.mock import patch

from event_relay.callback_policy import CallbackFailure
from event_relay.private_runtime import private_runtime, send_https


class LoopbackTests(unittest.TestCase):
    def test_authenticated_mcp_over_tcp(self):
        bearer = b"fixture-bearer-" * 3
        with private_runtime(":memory:", bearer, b"fixture-producer-" * 3) as (server, _):
            def request(token):
                conn = HTTPConnection("127.0.0.1", server.server_port, timeout=3)
                try:
                    conn.request("POST", "/mcp",
                                 b'{"jsonrpc":"2.0","id":1,"method":"initialize"}',
                                 {"Content-Type": "application/json",
                                  "Authorization": "Bearer " + token.decode()})
                    with conn.getresponse() as response:
                        return response.status, response.read()
                finally:
                    conn.close()

            with ThreadPoolExecutor(max_workers=1) as pool:
                server.timeout = 3
                for token, status in ((b"wrong", 401), (bearer, 200)):
                    result = pool.submit(request, token)
                    server.handle_request()
                    actual, body = result.result(timeout=3)
                    self.assertEqual(actual, status)
                    if status == 200:
                        self.assertEqual(json.loads(body)["result"]["capabilities"],
                                         {"events": {}, "tools": {}})

    def test_direct_https_over_tcp(self):
        with TemporaryDirectory() as directory:
            path = Path(directory)
            for command in (
                ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                 "-subj", "/CN=Relay Fixture CA", "-keyout", "ca.key", "-out", "ca.pem",
                 "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                 "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                 "-addext", "subjectKeyIdentifier=hash"],
                ["req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj",
                 "/CN=relay-fixture.invalid", "-keyout", "server.key", "-out", "server.csr"],
                ["x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                 "-CAcreateserial", "-out", "server.pem", "-days", "1", "-extfile", "server.ext"],
            ):
                if command[0] == "x509":
                    (path / "server.ext").write_text(
                        "basicConstraints=critical,CA:FALSE\n"
                        "keyUsage=critical,digitalSignature,keyEncipherment\n"
                        "extendedKeyUsage=serverAuth\n"
                        "subjectAltName=DNS:relay-fixture.invalid\n"
                        "subjectKeyIdentifier=hash\n"
                        "authorityKeyIdentifier=keyid:always\n",
                        encoding="ascii",
                    )
                subprocess.run(["openssl", *command], cwd=path, check=True,
                               capture_output=True, timeout=15)
            tls_server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls_server.load_cert_chain(path / "server.pem", path / "server.key")
            trusted = ssl.create_default_context(cafile=str(path / "ca.pem"))
            untrusted = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            seen = []

            class Handler(BaseHTTPRequestHandler):
                def log_message(self, *_):
                    pass

                def do_POST(self):
                    seen.append(self.path)
                    self.rfile.read(int(self.headers["Content-Length"]))
                    try:
                        if self.path == "/redirect":
                            self.send_response(302)
                            self.send_header("Location", "/followed")
                            self.end_headers()
                        elif self.path == "/large":
                            self.send_response(200)
                            self.end_headers()
                            self.wfile.write(b"x" * 2049)
                        elif self.path == "/slow-headers":
                            sleep(2)
                            self.send_response(204)
                            self.end_headers()
                        elif self.path == "/slow-body":
                            self.send_response(200)
                            self.send_header("Content-Length", "2")
                            self.end_headers()
                            self.wfile.write(b"x")
                            sleep(2)
                            self.wfile.write(b"y")
                        else:
                            self.send_response(204)
                            self.end_headers()
                    except OSError:
                        pass

            class TLSServer(ThreadingHTTPServer):
                def get_request(self):
                    raw, address = super().get_request()
                    try:
                        raw.settimeout(3)
                        return tls_server.wrap_socket(raw, server_side=True), address
                    except OSError:
                        raw.close()
                        raise

            with TLSServer(("127.0.0.1", 0), Handler) as server:
                worker = Thread(target=server.serve_forever, daemon=True)
                worker.start()
                try:
                    def fixture_dial(sock, address):
                        self.assertEqual(address, "93.184.215.14")
                        sock.connect(("127.0.0.1", server.server_port))

                    def post(target, host="relay-fixture.invalid", context=trusted, budget=2):
                        with (patch("event_relay.private_runtime._dial", fixture_dial),
                              patch("event_relay.private_runtime.ssl.create_default_context",
                                    return_value=context)):
                            return send_https(host, "93.184.215.14", target, b"{}", {},
                                              deadline=monotonic() + budget, max_response=2048)

                    self.assertEqual(post("/ok"), (204, b""))
                    for target in ("/redirect", "/large"):
                        with self.assertRaises(OSError):
                            post(target)
                    for host, context in (("wrong.invalid", trusted),
                                          ("relay-fixture.invalid", untrusted)):
                        with self.assertRaises(CallbackFailure) as failure:
                            post("/bad-cert", host, context)
                        self.assertEqual(failure.exception.reason, "tls_verification_failed")
                    for target in ("/slow-headers", "/slow-body"):
                        started = monotonic()
                        with self.assertRaises(OSError):
                            post(target, budget=0.4)
                        self.assertLess(monotonic() - started, 1.5)
                    self.assertEqual(seen, ["/ok", "/redirect", "/large",
                                            "/slow-headers", "/slow-body"])
                finally:
                    server.shutdown()
                    worker.join(timeout=3)

            class IPv6TLSServer(TLSServer):
                address_family = socket.AF_INET6

            try:
                ipv6_server = IPv6TLSServer(("::1", 0), Handler)
            except OSError:
                self.skipTest("IPv6 loopback is unavailable in this test container")
            with ipv6_server as server:
                worker = Thread(target=server.serve_forever, daemon=True)
                worker.start()
                try:
                    def fixture_dial_ipv6(sock, address):
                        self.assertEqual(address, "2606:4700:4700::1111")
                        sock.connect(("::1", server.server_port, 0, 0))

                    with patch("event_relay.private_runtime._dial", fixture_dial_ipv6):
                        self.assertEqual(
                            send_https("relay-fixture.invalid", "2606:4700:4700::1111", "/ok",
                                       b"{}", {}, deadline=monotonic() + 2, max_response=2048),
                            (204, b""),
                        )
                    self.assertEqual(seen[-1], "/ok")
                finally:
                    server.shutdown()
                    worker.join(timeout=3)

            with socket.socket() as stalled:
                stalled.bind(("127.0.0.1", 0))
                stalled.listen(1)
                # The kernel accepts TCP, but no server consumes the TLS hello.
                def stalled_dial(sock, _address):
                    sock.connect(stalled.getsockname())

                with (patch("event_relay.private_runtime._dial", stalled_dial),
                      patch("event_relay.private_runtime.ssl.create_default_context",
                            return_value=trusted)):
                    started = monotonic()
                    with self.assertRaises(OSError):
                        send_https("relay-fixture.invalid", "93.184.215.14", "/", b"{}", {},
                                   deadline=started + 0.4, max_response=2048)
                    self.assertLess(monotonic() - started, 1.5)
