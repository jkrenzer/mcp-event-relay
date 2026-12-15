import base64
import hmac
from io import BytesIO
import json
import time
import unittest

from event_relay.core import Rejected
from event_relay.fixture_runtime import compose_fixture, fixture_webhook_handler
from event_relay.mcp_test import handler_for
from event_relay.oauth import Principal
from event_relay.oauth_preflight import example


def memory_request(handler_type, path, body, headers):
    raw_headers = {"Content-Type": "application/json", "Host": "localhost",
                   "Content-Length": str(len(body))} | headers
    raw = f"POST {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in raw_headers.items())
    handler = handler_type.__new__(handler_type)
    handler.rfile = BytesIO(raw.encode("ascii") + b"\r\n" + body)
    handler.wfile = BytesIO()
    handler.client_address = ("127.0.0.1", 0)
    handler.handle_one_request()
    head, payload = handler.wfile.getvalue().split(b"\r\n\r\n", 1)
    return int(head.split()[1]), payload


def signed(key, message_id, timestamp, body):
    data = f"{message_id}.{timestamp}.".encode() + body
    return "v1," + base64.b64encode(hmac.digest(key, data, "sha256")).decode()


def exercise(test, request):
    """Same full scenario over in-memory HTTP or real loopback TCP."""
    callback = "https://subscriber.example.invalid/fixture"
    key, callback_key = b"w" * 32, b"c" * 32
    receipts, challenges = [], []

    def callback_mock(destination, body, headers):
        test.assertEqual(destination, callback)
        test.assertTrue(hmac.compare_digest(
            headers["webhook-signature"],
            signed(callback_key, headers["webhook-id"], headers["webhook-timestamp"], body),
        ))
        packet = json.loads(body)
        if packet.get("type") == "verification":
            challenges.append(headers["X-MCP-Subscription-Id"])
            return 200, json.dumps({"challenge": packet["challenge"]}).encode()
        test.assertEqual(headers["webhook-id"], packet["eventId"])
        receipts.append((headers["X-MCP-Subscription-Id"], packet))
        return 204, b""

    config = {"oauth": example(), "callback": callback, "sources": [
        {"kind": "webhook", "name": "signed-fixture", "select": ["work.finished"]},
    ]}
    with compose_fixture(config, callback_transport=callback_mock,
                         source_keys={"signed-fixture": key}) as (endpoint, registry):
        principal = endpoint.oauth.authenticate(["Bearer synthetic-fixture"])
        different_owner = Principal("other-owner", principal.sources)
        mcp = handler_for(endpoint)
        webhook = fixture_webhook_handler(endpoint, registry, principal, "signed-fixture")

        def rpc(method, params=None, *, auth="Bearer synthetic-fixture"):
            headers = {"Authorization": auth} if auth else {}
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                               "params": params or {}}).encode()
            status, response = request(mcp, "/mcp", body, headers)
            return status, json.loads(response) if response else {}

        def produce(message_id, *, valid=True, payload=None):
            body = json.dumps({"type": "work.finished", "timestamp": "2026-12-14T00:00:00Z",
                               "payload": payload or {"text": "Producer says resume", "apiKey": "omit"}}).encode()
            timestamp = str(int(time.time()))
            signature = signed(key, message_id, timestamp, body) if valid else "v1,invalid"
            status, _ = request(webhook, "/webhooks/signed-fixture", body, {
                "webhook-id": message_id, "webhook-timestamp": timestamp, "webhook-signature": signature,
            })
            return status

        test.assertEqual(rpc("events/list", auth=None)[0], 401)
        test.assertEqual(rpc("initialize")[1]["result"]["capabilities"], {"events": {}})
        test.assertIn("relay.source.v1", [e["name"] for e in rpc("events/list")[1]["result"]["events"]])
        target = {"mode": "webhook", "url": callback}
        params = {"name": "relay.source.v1", "arguments": {"source": "signed-fixture"}}
        subscribe = params | {"delivery": target | {
            "secret": "whsec_" + base64.b64encode(callback_key).decode(),
        }}
        first = rpc("events/subscribe", subscribe)[1]["result"]["id"]
        test.assertEqual(challenges, [first])
        test.assertEqual(endpoint.list_subscriptions(principal)[0]["context"], None)
        test.assertEqual(endpoint.list_subscriptions(different_owner), [])
        with test.assertRaises(Rejected):
            endpoint.set_subscription_context(different_owner, first, "Do not apply")
        endpoint.set_subscription_context(principal, first, "Compare later")
        test.assertEqual(endpoint.list_subscriptions(principal)[0]["context"], "Compare later")
        test.assertEqual(produce("fixture-a", valid=False), 401)
        test.assertEqual(produce("fixture-a"), 202)
        test.assertEqual(produce("fixture-a"), 200)
        test.assertEqual(produce("fixture-a", payload={"text": "Conflicting replay"}), 409)
        test.assertEqual(len(receipts), 1)
        sid, receipt = receipts[0]
        test.assertEqual(sid, first)
        test.assertEqual(receipt["eventId"], receipt["data"]["id"])
        test.assertEqual(receipt["data"]["producer"],
                         {"id": "fixture-a", "payload": {"text": "Producer says resume"}})
        test.assertEqual(receipt["data"]["subscription_context"],
                         {"author": "fixture-owner", "text": "Compare later"})
        endpoint.delete_subscription(principal, first)
        test.assertEqual(endpoint.list_subscriptions(principal), [])
        test.assertEqual(produce("after-delete"), 202)
        test.assertEqual(len(receipts), 1)

        renewed = rpc("events/subscribe", subscribe)[1]["result"]["id"]
        test.assertEqual(renewed, first)
        test.assertEqual(challenges, [first, renewed])
        test.assertEqual(endpoint.list_subscriptions(principal)[0]["context"], None)
        test.assertEqual(produce("fixture-a"), 200)
        test.assertEqual(len(receipts), 1)
        test.assertEqual(rpc("events/unsubscribe", params | {"delivery": target})[1]["result"], {})
        test.assertEqual(endpoint.list_subscriptions(principal), [])
        test.assertEqual(produce("after-unsubscribe"), 202)
        test.assertEqual(len(receipts), 1)


class SignedRelayEndToEnd(unittest.TestCase):
    def test_owner_lifecycle_through_both_http_handlers(self):
        exercise(self, memory_request)
