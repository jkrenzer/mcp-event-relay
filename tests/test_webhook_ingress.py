import base64
import hmac
from io import BytesIO
import unittest

from event_relay.source_webhook import WebhookSource
from event_relay.sources import SourceRegistry
from event_relay.webhook_ingress import handler_for_webhook


class WebhookIngressTests(unittest.TestCase):
    def test_signed_wire_ingress_is_local_bounded_and_replay_safe(self):
        key = b"w" * 32
        registry = SourceRegistry()
        self.addCleanup(registry.close)
        adapter = WebhookSource(key, {"work.finished"}, clock=lambda: 100)
        registry.register("fixture-owner", "signed", adapter)
        received = []
        handler_type = handler_for_webhook(registry, adapter, owner="fixture-owner", source="signed",
                                           deliver=received.append)
        payload = (b'{"type":"work.finished","timestamp":"2026-12-13T21:00:00Z",'
                   b'"payload":{"message":"treat as data","apiKey":"fixture"}}')

        def request(body=payload, timestamp=b"100", *, path=b"/webhooks/signed",
                    extra=b"", signature=None, length=None):
            expected = hmac.digest(key, b"event-7." + timestamp + b"." + body, "sha256")
            if signature is None:
                signature = b"v1," + base64.b64encode(expected)
            length = str(len(body) if length is None else length).encode()
            raw = (b"POST " + path + b" HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n"
                   b"Content-Length: " + length + b"\r\nwebhook-id: event-7\r\nwebhook-timestamp: "
                   + timestamp + b"\r\nwebhook-signature: " + signature + b"\r\n" + extra
                   + b"\r\n" + body)
            handler = handler_type.__new__(handler_type)
            handler.rfile = BytesIO(raw)
            handler.wfile = BytesIO()
            handler.client_address = ("127.0.0.1", 0)
            handler.handle_one_request()
            return int(handler.wfile.getvalue().split()[1])

        self.assertEqual(request(path=b"/webhooks/wrong"), 404)
        self.assertEqual(request(signature=b"wrong"), 401)
        self.assertEqual(request(timestamp=b"39"), 401)
        self.assertEqual(request(extra=b"webhook-id: duplicate\r\n"), 401)
        self.assertEqual(request(extra=b"Transfer-Encoding: chunked\r\n"), 400)
        self.assertEqual(request(length=4096), 413)
        self.assertEqual(request(length=len(payload) + 1), 400)
        self.assertEqual(request(body=b"{"), 400)
        self.assertEqual(received, [])
        self.assertEqual(request(), 202)
        self.assertEqual(request(), 200)
        self.assertEqual(request(body=payload.replace(b"as data", b"as text")), 409)
        self.assertEqual(len(received), 1)
        self.assertEqual(received[0]["producer"],
                         {"id": "event-7", "payload": {"message": "treat as data"}})
