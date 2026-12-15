"""Opt-in real TCP test for signed ingress with a recording sink."""
import base64
from concurrent.futures import ThreadPoolExecutor
import hmac
from http.client import HTTPConnection
from http.server import HTTPServer
import unittest

from event_relay.source_webhook import WebhookSource
from event_relay.sources import SourceRegistry
from event_relay.webhook_ingress import handler_for_webhook


class WebhookTCPFixture(unittest.TestCase):
    def test_signed_webhook_over_real_loopback(self):
        body = b'{"type":"work.finished","timestamp":"2026-12-13T21:00:00Z","payload":{"state":"done"}}'
        key = b"w" * 32
        signature = base64.b64encode(hmac.digest(key, b"event-7.100." + body, "sha256")).decode()
        registry = SourceRegistry()
        self.addCleanup(registry.close)
        adapter = WebhookSource(key, {"work.finished"}, clock=lambda: 100)
        registry.register("fixture-owner", "signed", adapter)
        received = []
        handler = handler_for_webhook(registry, adapter, owner="fixture-owner", source="signed",
                                      deliver=received.append)
        with HTTPServer(("127.0.0.1", 0), handler) as server:
            server.timeout = 3

            def post(value):
                conn = HTTPConnection("127.0.0.1", server.server_port, timeout=3)
                try:
                    conn.request("POST", "/webhooks/signed", body, {
                        "Content-Type": "application/json",
                        "webhook-id": "event-7", "webhook-timestamp": "100",
                        "webhook-signature": "v1," + value,
                    })
                    with conn.getresponse() as response:
                        self.assertEqual(response.read(), b"")
                        return response.status
                finally:
                    conn.close()

            with ThreadPoolExecutor(max_workers=1) as pool:
                for supplied, expected in (("bad", 401), (signature, 202), (signature, 200)):
                    request = pool.submit(post, supplied)
                    server.handle_request()
                    self.assertEqual(request.result(timeout=3), expected)
        self.assertEqual([record["producer"] for record in received],
                         [{"id": "event-7", "payload": {"state": "done"}}])
