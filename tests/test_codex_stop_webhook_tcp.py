"""Loopback-only Codex Stop to authenticated Relay subscription smoke."""
import base64
import hashlib
import hmac
from http.client import HTTPConnection
import json
from pathlib import Path
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from codex_stop_canary import SOURCE, build_event, send_from_hook
from event_relay.oauth import OAuthResource
from event_relay.oauth_preflight import example
from event_relay.private_runtime import private_runtime
from event_relay.source_webhook import WebhookSource
from event_relay.sources import SourceRegistry
from event_relay_forwarder.sender import sign_request


class CodexStopWebhookLoopbackTests(unittest.TestCase):
    def test_signed_stop_reaches_authenticated_subscription_once_and_unsubscribe_stops_wake(self):
        source_key = b"s" * 32
        callback_key = b"c" * 32
        oauth_token = "synthetic-oauth-token"
        owner = "radius-owner"
        callback_url = "https://subscriber.example.invalid/fixture"
        producer_url = f"https://relay.example.invalid/webhooks/{SOURCE}"
        received = []
        challenge_ids = []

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
                challenge_ids.append(headers["X-MCP-Subscription-Id"])
                return 200, json.dumps({"challenge": packet["challenge"]}).encode()
            received.append(packet)
            return 204, b""

        fixture = example()
        claims = fixture["claims"] | {"sub": owner}
        access = OAuthResource(
            issuer=fixture["issuer"], resource=fixture["resource"],
            metadata_url=fixture["metadata_url"], owners={owner: {SOURCE}},
            event_grants={owner: {"relay.source.v1"}},
            introspect=lambda token: claims if token == oauth_token else {},
        )
        registry = SourceRegistry()
        self.addCleanup(registry.close)
        adapter = WebhookSource(source_key, {"coding.agent.turn_stopped"})
        registry.register(owner, SOURCE, adapter)

        # Both endpoints bind only to loopback. DNS resolution and callback
        # transport are injected, so this test cannot contact the outside.
        with private_runtime(
            ":memory:", None, b"p" * 32, oauth=access,
            approved_callback=callback_url,
            callback_resolver=lambda _host, *, deadline: ["8.8.8.8"],
            callback_sender=lambda _host, _address, _target, body, headers, **_bounds:
                callback_sender(callback_url, body, headers),
            webhook_sources={SOURCE: (registry, adapter, owner)},
            port=0,
        ) as (server, _relay):
            self.assertEqual(server.server_address[0], "127.0.0.1")

            def request(method, path, body=b"", headers=None):
                headers = {} if headers is None else dict(headers)
                with ThreadPoolExecutor(max_workers=1) as pool:
                    def client_request():
                        connection = HTTPConnection("127.0.0.1", server.server_port, timeout=3)
                        try:
                            connection.request(method, path, body=body, headers=headers)
                            response = connection.getresponse()
                            return response.status, response.read()
                        finally:
                            connection.close()

                    result = pool.submit(client_request)
                    # The runtime requires SQLite and request handling to stay
                    # on the owning thread; only the loopback client is threaded.
                    server.handle_request()
                    return result.result(timeout=3)

            def rpc(method, params=None, *, token=oauth_token):
                request_body = json.dumps({
                    "jsonrpc": "2.0", "id": 1, "method": method,
                    "params": {} if params is None else params,
                }).encode()
                status, raw = request("POST", "/mcp", request_body, {
                    "Authorization": "Bearer " + token,
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                })
                return status, json.loads(raw) if raw else {}

            self.assertEqual(rpc("events/list", token="x" * 40)[0], 401)
            status, discovery = rpc("events/list")
            self.assertEqual(status, 200)
            self.assertIn("relay.source.v1", [event["name"] for event in discovery["result"]["events"]])

            subscription_params = {
                "name": "relay.source.v1",
                "arguments": {"source": SOURCE},
                "delivery": {
                    "mode": "webhook",
                    "url": callback_url,
                    "secret": "whsec_" + base64.b64encode(callback_key).decode(),
                },
            }
            status, subscribed = rpc("events/subscribe", subscription_params)
            self.assertEqual(status, 200)
            subscription_id = subscribed["result"]["id"]
            self.assertEqual(challenge_ids, [subscription_id])

            with tempfile.TemporaryDirectory() as temporary:
                key_file = Path(temporary) / "source-signing-key"
                key_file.write_bytes(source_key)
                key_file.chmod(0o600)
                hook_config = {
                    "RELAY_CODEX_STOP_CANARY_ENABLED": "1",
                    "RELAY_CODEX_STOP_CANARY_WEBHOOK_URL": producer_url,
                    "RELAY_CODEX_STOP_CANARY_SECRET_FILE": str(key_file),
                }
                hook = json.dumps({
                    "hook_event_name": "Stop", "session_id": "session-smoke",
                    "turn_id": "turn-smoke", "stop_hook_active": False,
                    "transcript_path": "must-not-forward", "last_assistant_message": "must-not-forward",
                }).encode()
                fixed_time = int(time.time())
                fixed_clock = lambda: fixed_time

                event_id, event_body = build_event(hook, now=fixed_clock())

                bad_signature = sign_request(
                    event_body, b"x" * 32, event_id, str(fixed_time),
                )
                self.assertEqual(request("POST", f"/webhooks/{SOURCE}",
                                         event_body, bad_signature)[0], 401)

                def loopback_sender(target, body, secret, message_id):
                    self.assertEqual(target, producer_url)
                    signed_headers = sign_request(body, secret, message_id, str(int(time.time())))
                    status, _ = request("POST", f"/webhooks/{SOURCE}", body, signed_headers)
                    return status

                self.assertEqual(send_from_hook(hook, environ=hook_config,
                                                sender=loopback_sender, clock=fixed_clock), 202)
                self.assertEqual(send_from_hook(hook, environ=hook_config,
                                                sender=loopback_sender, clock=fixed_clock), 200)

                packet = build_event(json.dumps({
                    "hook_event_name": "Stop", "session_id": "session-smoke",
                    "turn_id": "turn-conflict", "stop_hook_active": False,
                }).encode(), now=fixed_clock())[1]
                event_id, _ = build_event(hook, now=fixed_clock())
                conflict_headers = sign_request(packet, source_key, event_id, str(int(time.time())))
                conflict_status, _ = request("POST", f"/webhooks/{SOURCE}", packet, conflict_headers)
                self.assertEqual(conflict_status, 409)

                wrong_path_status, _ = request("POST", "/webhooks/not-the-source", b"{}", {})
                self.assertEqual(wrong_path_status, 404)

                self.assertEqual(len(received), 1)
                expected_event_id = hashlib.sha256(json.dumps(
                    [owner, SOURCE, "coding.agent.turn_stopped", event_id],
                    separators=(",", ":"),
                ).encode()).hexdigest()
                self.assertEqual(received[0]["eventId"], expected_event_id)
                self.assertEqual(len(received[0]["eventId"]), 64)
                self.assertTrue(received[0]["timestamp"].endswith("Z"))
                self.assertEqual(received[0]["name"], "relay.source.v1")
                self.assertEqual(received[0]["data"]["source"], SOURCE)
                self.assertEqual(received[0]["data"]["producer"]["id"], event_id)
                self.assertEqual(received[0]["data"]["producer"]["payload"], {
                    "marker": "relay-stop-canary-v1", "session_id": "session-smoke",
                    "turn_id": "turn-smoke", "outcome": "unknown",
                })
                self.assertNotIn("must-not-forward", json.dumps(received[0]))

                status, _ = rpc("events/unsubscribe", subscription_params | {
                    "delivery": {"mode": "webhook", "url": callback_url},
                })
                self.assertEqual(status, 200)
                later_hook = json.dumps({
                    "hook_event_name": "Stop", "session_id": "session-smoke",
                    "turn_id": "turn-after-unsubscribe", "stop_hook_active": False,
                }).encode()
                self.assertEqual(send_from_hook(later_hook, environ=hook_config,
                                                sender=loopback_sender, clock=fixed_clock), 202)
                self.assertEqual(len(received), 1)

if __name__ == "__main__":
    unittest.main()
