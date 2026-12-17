import base64
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from event_relay.completion import submit_completion
from event_relay.core import Relay
from event_relay.mcp_test import EventEndpoint
from event_relay.oauth import OAuthResource, Principal


class DeliveryRestartTests(unittest.TestCase):
    def test_partial_delivery_resumes_per_subscription(self):
        oauth = OAuthResource(issuer="https://issuer.example.invalid",
                              resource="https://relay.example.invalid/mcp",
                              metadata_url="https://relay.example.invalid/.well-known/oauth-protected-resource/mcp",
                              owners={"one": {"fixture"}, "two": {"fixture"}}, introspect=lambda _: {})
        url = "https://subscriber.example.invalid/callback"
        attempted = []

        def callback(_url, raw, headers):
            body = json.loads(raw)
            if body.get("type") == "verification":
                return 200, json.dumps({"challenge": body["challenge"]}).encode()
            attempted.append((headers["X-MCP-Subscription-Id"], headers["webhook-id"]))
            return (503 if len(attempted) == 2 else 204), b""

        def endpoint(path):
            return EventEndpoint(path, oauth=oauth, approved_url=url, callback_transport=callback)

        def try_delivery(runtime):
            relay = Relay(b"p" * 32, runtime)
            submit_completion(relay, b"p" * 32, source="fixture", session_id="run",
                              timestamp="2026-12-13T21:00:00Z")
            relay.tick(0)
            return next(iter(relay.records.values())).state

        with TemporaryDirectory() as temporary:
            path = Path(temporary) / "fixture.sqlite"
            first = endpoint(path)
            try:
                params = {"name": "session.finished", "arguments": {"source": "fixture"},
                          "delivery": {"mode": "webhook", "url": url,
                                       "secret": "whsec_" + base64.b64encode(b"f" * 32).decode()}}
                ids = {first.dispatch("events/subscribe", params, Principal(owner, frozenset({"fixture"})), authenticated=True)["id"]
                       for owner in ("one", "two")}
                self.assertEqual(len(ids), 2)
                self.assertEqual(try_delivery(first), "pending")
                self.assertEqual({sid for sid, _ in attempted}, ids)
            finally:
                first.db.close()
            reopened = endpoint(path)
            try:
                self.assertEqual(try_delivery(reopened), "delivered")
                self.assertEqual(len(attempted), 3)
                self.assertEqual(attempted[-1], attempted[1])
                self.assertEqual(try_delivery(reopened), "delivered")
                self.assertEqual(len(attempted), 3)
            finally:
                reopened.db.close()
