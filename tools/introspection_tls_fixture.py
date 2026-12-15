"""Opt-in real TLS issuer fixture. All addresses, claims and keys are synthetic."""
import base64
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import socket
import ssl
from tempfile import TemporaryDirectory
from threading import Thread
import time
from unittest.mock import patch
from urllib.parse import parse_qs

from event_relay.introspection import IntrospectionClient
from event_relay.mcp_test import EventEndpoint, handler_for
from event_relay.oauth import OAuthResource
from .optional_transport_fixture import fixture_tls

HOST = "issuer.example.invalid"
RESOURCE = "https://relay.example.invalid/mcp"
METADATA = "https://relay.example.invalid/.well-known/oauth-protected-resource/mcp"
ISSUER = "https://" + HOST
NUMERIC_PEER = "93.184.215.14"


def main():
    now = int(time.time())
    valid = {"active": True, "iss": ISSUER, "aud": RESOURCE, "scope": "relay:events",
             "iat": now, "exp": now + 60, "sub": "fixture-owner"}
    claims = {"good": valid, "bad-issuer": valid | {"iss": "https://other.example.invalid"},
              "bad-audience": valid | {"aud": "https://other.example.invalid/mcp"},
              "bad-scope": valid | {"scope": "unrelated"}, "inactive": {"active": False}}
    seen = []

    class IssuerHandler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            assert self.path in ("/introspect", "/redirect", "/slow")
            assert self.headers["Authorization"] == "Basic Zml4dHVyZTpzeW50aGV0aWM="
            assert self.headers.get_content_type() == "application/x-www-form-urlencoded"
            body = self.rfile.read(int(self.headers["Content-Length"])).decode("ascii")
            form = parse_qs(body, strict_parsing=True)
            assert form.keys() == {"token", "token_type_hint"}
            assert form["token_type_hint"] == ["access_token"]
            token, = form["token"]
            seen.append(self.path)
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "/introspect")
                self.end_headers()
                return
            if self.path == "/slow":
                time.sleep(2.5)
                self.close_connection = True
                return
            response = json.dumps(claims[token]).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

    class TLSIssuer(HTTPServer):
        def get_request(self):
            raw, address = super().get_request()
            try:
                raw.settimeout(3)
                return server_tls.wrap_socket(raw, server_side=True), address
            except OSError:
                raw.close()
                raise

    shadow = {"dispatch": 0, "challenge": 0}
    key = b"fixture-callback-signing-key-only"

    def recorder(_url, body, _headers):
        payload = json.loads(body)
        assert payload["type"] == "verification"
        shadow["challenge"] += 1
        return 200, json.dumps({"challenge": payload["challenge"]}).encode()

    class EndpointProbe(EventEndpoint):
        def dispatch(self, *args, **kwargs):
            shadow["dispatch"] += 1
            return super().dispatch(*args, **kwargs)

    def resolve(host, *, deadline):
        assert host in (HOST, "wrong.example.invalid") and deadline > time.monotonic()
        return (NUMERIC_PEER,)

    def roundtrip(token, expected, *, issuer_host=HOST, path="/introspect", method="initialize"):
        introspect = IntrospectionClient("https://" + issuer_host + path, "fixture", "synthetic",
                                         resolve=resolve)
        oauth = OAuthResource(issuer=ISSUER, resource=RESOURCE, metadata_url=METADATA,
                              owners={"fixture-owner": {"fixture"}}, introspect=introspect)
        destination = "https://callback.example.invalid/fixture"
        endpoint = EndpointProbe(":memory:", oauth=oauth, approved_url=destination, callback_transport=recorder)
        original_count = shadow["dispatch"]
        try:
            with HTTPServer(("127.0.0.1", 0), handler_for(endpoint)) as mcp:
                mcp.timeout = 4
                params = None if method == "initialize" else {
                    "name": "session.finished", "arguments": {"source": "fixture"},
                    "delivery": {"mode": "webhook", "url": destination,
                                 "secret": "whsec_" + base64.b64encode(key).decode()},
                }

                def send():
                    conn = HTTPConnection("127.0.0.1", mcp.server_port, timeout=5)
                    try:
                        conn.request("POST", "/mcp", json.dumps({
                            "jsonrpc": "2.0", "id": 1, "method": method, "params": params or {},
                        }), {"Content-Type": "application/json", "Authorization": "Bearer " + token})
                        with conn.getresponse() as response:
                            return response.status, response.read()
                    finally:
                        conn.close()

                with ThreadPoolExecutor(max_workers=1) as pool:
                    result = pool.submit(send)
                    mcp.handle_request()
                    status, payload = result.result(timeout=5)
                assert status == expected, (method, status, expected)
                assert shadow["dispatch"] == original_count + (1 if expected == 200 else 0)
                if expected == 200:
                    return json.loads(payload)["result"]
                assert payload == b""
        finally:
            endpoint.db.close()

    with TemporaryDirectory(prefix="issuer-ca-") as directory:
        server_tls, trusted = fixture_tls(Path(directory), "DNS:" + HOST)
        untrusted = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        with TLSIssuer(("127.0.0.1", 0), IssuerHandler) as server:
            worker = Thread(target=server.serve_forever, daemon=True)
            worker.start()

            def fixture_dial(sock, address):
                assert address == NUMERIC_PEER
                sock.connect(("127.0.0.1", server.server_port))

            try:
                with (patch("event_relay.private_runtime._dial", fixture_dial),
                      patch("event_relay.private_runtime.ssl.create_default_context", return_value=trusted)):
                    assert roundtrip("good", 200)["capabilities"] == {"events": {}}
                    assert roundtrip("good", 200, method="events/subscribe")["id"].startswith("sub_")
                    for token, status in (("bad-issuer", 401), ("bad-audience", 401),
                                          ("bad-scope", 403), ("inactive", 401)):
                        roundtrip(token, status, method="events/subscribe")
                    before = len(seen)
                    roundtrip("good", 503, issuer_host="wrong.example.invalid")
                    assert len(seen) == before
                    roundtrip("good", 503, path="/redirect")
                    assert seen[before:] == ["/redirect"]
                    started = time.monotonic()
                    roundtrip("good", 503, path="/slow")
                    assert time.monotonic() - started < 3
                with (patch("event_relay.private_runtime._dial", fixture_dial),
                      patch("event_relay.private_runtime.ssl.create_default_context", return_value=untrusted)):
                    before = len(seen)
                    roundtrip("good", 503)
                    assert len(seen) == before
            finally:
                server.shutdown()
                worker.join(timeout=4)
        # A bound socket with no listen() gives a deterministic TCP refusal.
        with socket.socket() as unavailable:
            unavailable.bind(("127.0.0.1", 0))
            def refused_dial(sock, address):
                assert address == NUMERIC_PEER
                sock.connect(unavailable.getsockname())

            with patch("event_relay.private_runtime._dial", refused_dial):
                roundtrip("good", 503)
    assert shadow == {"dispatch": 2, "challenge": 1}
    print("PASS: real introspection HTTPS and authenticated MCP TCP; all invalid auth blocked before dispatch")


if __name__ == "__main__":
    main()
