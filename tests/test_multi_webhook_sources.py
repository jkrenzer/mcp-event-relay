"""Loopback test for isolated owner-scoped signed producer sources."""
import base64
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
import hashlib
import hmac
import json
import time
import unittest

from event_relay.private_runtime import private_runtime
from event_relay.scoped_bearer import ScopedBearer
from event_relay.source_webhook import WebhookSource
from event_relay.sources import SourceRegistry
from custom_components.event_relay_forwarder.sender import sign_request


class MultiWebhookSourceLoopbackTests(unittest.TestCase):
    def test_existing_ha_wake_and_new_canary_keep_distinct_scope_keys_and_receipts(self):
        owner_ha, owner_canary = "owner-ha", "owner-canary"
        source_ha, source_canary = "ha-radius-wake", "radius-canary"
        token_ha, token_canary = "a" * 40, "b" * 40
        source_key_ha, source_key_canary = b"h" * 32, b"c" * 32
        callback_key_ha, callback_key_canary = b"x" * 32, b"y" * 32
        callback_url = "https://subscriber.example.invalid/events"
        received = []
        subscription_ids = {
            "sub_" + hashlib.sha256(json.dumps(
                [owner_ha, callback_url, "relay.source.v1", source_ha],
            ).encode()).hexdigest(): (owner_ha, callback_key_ha),
            "sub_" + hashlib.sha256(json.dumps(
                [owner_canary, callback_url, "relay.source.v1", source_canary],
            ).encode()).hexdigest(): (owner_canary, callback_key_canary),
        }

        def callback_for(owner, callback_key):
            def send(url, body, headers):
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
                    return 200, json.dumps({"challenge": packet["challenge"]}).encode()
                received.append((owner, packet))
                return 204, b""
            return send

        oauth = ScopedBearer([
            {"owner": owner_ha, "token": token_ha, "sources": [source_ha],
             "events": ["relay.source.v1"]},
            {"owner": owner_canary, "token": token_canary, "sources": [source_canary],
             "events": ["relay.source.v1"]},
        ])
        registry = SourceRegistry()
        self.addCleanup(registry.close)
        adapter_ha = WebhookSource(source_key_ha, {"ha.event"})
        adapter_canary = WebhookSource(source_key_canary, {"coding.agent.turn_stopped"})
        registry.register(owner_ha, source_ha, adapter_ha)
        registry.register(owner_canary, source_canary, adapter_canary)
        webhook_sources = {
            source_ha: (registry, adapter_ha, owner_ha),
            source_canary: (registry, adapter_canary, owner_canary),
        }

        def send_callback(_host, _address, _target, body, headers, **_bounds):
            owner, key = subscription_ids[headers["X-MCP-Subscription-Id"]]
            return callback_for(owner, key)(callback_url, body, headers)

        with private_runtime(
            ":memory:", None, b"p" * 32, oauth=oauth, approved_callback=callback_url,
            callback_resolver=lambda _host, *, deadline: ["8.8.8.8"],
            callback_sender=send_callback, webhook_sources=webhook_sources, port=0,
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

                    pending = pool.submit(client_request)
                    server.handle_request()
                    return pending.result(timeout=3)

            def rpc(method, params, token):
                body = json.dumps({"jsonrpc": "2.0", "id": 1,
                                   "method": method, "params": params}).encode()
                status, raw = request("POST", "/mcp", body, {
                    "Authorization": "Bearer " + token,
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                })
                self.assertEqual(status, 200)
                return json.loads(raw)

            def subscribe(source, token, callback_key):
                return rpc("events/subscribe", {
                    "name": "relay.source.v1", "arguments": {"source": source},
                    "delivery": {"mode": "webhook", "url": callback_url,
                                 "secret": "whsec_" + base64.b64encode(callback_key).decode()},
                }, token)

            subscribed_ha = subscribe(source_ha, token_ha, callback_key_ha)
            subscribed_canary = subscribe(source_canary, token_canary, callback_key_canary)
            self.assertIn("result", subscribed_ha)
            self.assertIn("result", subscribed_canary)
            denied = rpc("events/subscribe", {
                "name": "relay.source.v1", "arguments": {"source": source_canary},
                "delivery": {"mode": "webhook", "url": callback_url,
                             "secret": "whsec_" + base64.b64encode(callback_key_ha).decode()},
            }, token_ha)
            self.assertEqual(denied["error"]["code"], -32001)

            now = str(int(time.time()))
            message_id = "a" * 64
            timestamp = "2026-12-18T12:00:00Z"
            ha_body = json.dumps({"type": "ha.event", "timestamp": timestamp,
                                  "payload": {"event_type": "ha.reminder", "data": {"marker": "ha"}}},
                                 separators=(",", ":")).encode()
            canary_body = json.dumps({"type": "coding.agent.turn_stopped", "timestamp": timestamp,
                                      "payload": {"marker": "manual"}},
                                     separators=(",", ":")).encode()

            bad_key = sign_request(canary_body, source_key_ha, message_id, now)
            self.assertEqual(request("POST", f"/webhooks/{source_canary}", canary_body, bad_key)[0], 401)
            for source, body, key in (
                (source_ha, ha_body, source_key_ha),
                (source_canary, canary_body, source_key_canary),
            ):
                headers = sign_request(body, key, message_id, now)
                self.assertEqual(request("POST", f"/webhooks/{source}", body, headers)[0], 202)
                self.assertEqual(request("POST", f"/webhooks/{source}", body, headers)[0], 200)

            self.assertEqual(len(received), 2)
            events_by_source = {item[1]["data"]["source"]: item for item in received}
            self.assertEqual(events_by_source[source_ha][0], owner_ha)
            self.assertEqual(events_by_source[source_canary][0], owner_canary)
            ha_event = events_by_source[source_ha][1]
            self.assertEqual(ha_event["data"]["producer"]["payload"], {
                "event_type": "ha.reminder", "data": {"marker": "ha"},
            })


if __name__ == "__main__":
    unittest.main()
