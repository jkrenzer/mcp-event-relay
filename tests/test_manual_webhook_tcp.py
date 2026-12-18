"""Loopback-only manual session event through the private Relay runtime."""
import base64
import hmac
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
import json
from pathlib import Path
import sys
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "custom_components"))

from event_relay.oauth import OAuthResource
from event_relay.oauth_preflight import example
from event_relay.private_runtime import private_runtime
from event_relay.source_webhook import WebhookSource
from event_relay.sources import SourceRegistry
from event_relay_forwarder.sender import sign_request
from manual_session_canary import LABEL, MARKER, SOURCE, send_manual_event


class ManualWebhookLoopbackTests(unittest.TestCase):
    def test_one_manual_event_is_signed_delivered_once_and_stops_after_unsubscribe(self):
        source_key = b"s" * 32
        callback_key = b"c" * 32
        token = "synthetic-oauth-token"
        owner = "radius-owner"
        callback_url = "https://subscriber.example.invalid/fixture"
        producer_url = f"https://relay.example.invalid/webhooks/{SOURCE}"
        delivered, challenges = [], []

        def callback_sender(url, body, headers):
            self.assertEqual(url, callback_url)
            expected = "v1," + base64.b64encode(hmac.digest(
                callback_key,
                headers["webhook-id"].encode() + b"." +
                headers["webhook-timestamp"].encode() + b"." + body,
                "sha256",
            )).decode()
            self.assertTrue(hmac.compare_digest(headers["webhook-signature"], expected))
            packet = json.loads(body)
            if packet.get("type") == "verification":
                challenges.append(headers["X-MCP-Subscription-Id"])
                return 200, json.dumps({"challenge": packet["challenge"]}).encode()
            delivered.append(packet)
            return 204, b""

        fixture = example()
        claims = fixture["claims"] | {"sub": owner}
        oauth = OAuthResource(
            issuer=fixture["issuer"], resource=fixture["resource"],
            metadata_url=fixture["metadata_url"], owners={owner: {SOURCE}},
            event_grants={owner: {"relay.source.v1"}},
            introspect=lambda candidate: claims if candidate == token else {},
        )
        registry = SourceRegistry()
        self.addCleanup(registry.close)
        adapter = WebhookSource(source_key, {"coding.agent.turn_stopped"})
        registry.register(owner, SOURCE, adapter)

        with private_runtime(
            ":memory:", None, b"p" * 32, oauth=oauth,
            approved_callback=callback_url,
            callback_resolver=lambda _host, *, deadline: ["8.8.8.8"],
            callback_sender=lambda _host, _address, _target, body, headers, **_bounds:
                callback_sender(callback_url, body, headers),
            webhook_sources={SOURCE: (registry, adapter, owner)}, port=0,
        ) as (server, _relay):
            self.assertEqual(server.server_address[0], "127.0.0.1")

            def request(method, path, body=b"", headers=None):
                with ThreadPoolExecutor(max_workers=1) as pool:
                    def client_request():
                        connection = HTTPConnection("127.0.0.1", server.server_port, timeout=3)
                        try:
                            connection.request(method, path, body=body,
                                              headers={} if headers is None else headers)
                            response = connection.getresponse()
                            return response.status, response.read()
                        finally:
                            connection.close()

                    response = pool.submit(client_request)
                    server.handle_request()
                    return response.result(timeout=3)

            def rpc(method, params=None, *, credential=token):
                body = json.dumps({
                    "jsonrpc": "2.0", "id": 1, "method": method,
                    "params": {} if params is None else params,
                }).encode()
                return request("POST", "/mcp", body, {
                    "Authorization": "Bearer " + credential,
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                })

            self.assertEqual(rpc("events/list", credential="invalid-token")[0], 401)
            status, discovery_raw = rpc("events/list")
            self.assertEqual(status, 200)
            discovery = json.loads(discovery_raw)
            self.assertIn("relay.source.v1", [event["name"] for event in discovery["result"]["events"]])

            subscription = {
                "name": "relay.source.v1", "arguments": {"source": SOURCE},
                "delivery": {
                    "mode": "webhook", "url": callback_url,
                    "secret": "whsec_" + base64.b64encode(callback_key).decode(),
                },
            }
            status, subscribed_raw = rpc("events/subscribe", subscription)
            self.assertEqual(status, 200)
            subscription_id = json.loads(subscribed_raw)["result"]["id"]
            self.assertEqual(challenges, [subscription_id])

            def local_sender(target, body, secret, message_id):
                self.assertEqual(target, producer_url)
                headers = sign_request(body, secret, message_id, str(int(time.time())))
                return request("POST", f"/webhooks/{SOURCE}", body, headers)[0]

            result = send_manual_event(
                producer_url, source_key, "session-smoke", "turn-smoke", "unknown",
                sender=local_sender, now=1797590000,
            )
            duplicate = send_manual_event(
                producer_url, source_key, "session-smoke", "turn-smoke", "unknown",
                sender=local_sender, now=1797590000,
            )
            self.assertEqual((result, duplicate), (202, 200))
            self.assertEqual(len(delivered), 1)
            packet = delivered[0]
            self.assertEqual(packet["name"], "relay.source.v1")
            self.assertEqual(packet["data"]["source"], SOURCE)
            self.assertEqual(packet["data"]["type"], "coding.agent.turn_stopped")
            self.assertEqual(packet["data"]["producer"]["payload"], {
                "marker": MARKER, "session_id": "session-smoke", "turn_id": "turn-smoke",
                "label": LABEL, "outcome": "unknown",
            })

            status, _ = rpc("events/unsubscribe", subscription | {
                "delivery": {"mode": "webhook", "url": callback_url},
            })
            self.assertEqual(status, 200)
            self.assertEqual(send_manual_event(
                producer_url, source_key, "session-smoke", "turn-after-unsubscribe", "unknown",
                sender=local_sender, now=1797590001,
            ), 202)
            self.assertEqual(len(delivered), 1)


if __name__ == "__main__":
    unittest.main()
