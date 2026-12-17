import base64
import hmac
from io import BytesIO
import json
import time
import unittest

from event_relay.core import Rejected
from event_relay.fixture_runtime import compose_fixture, fixture_webhook_handler
from event_relay.mcp_test import EventEndpoint, handler_for
from event_relay.scoped_bearer import ScopedBearer
from event_relay.oauth import OAuthResource, Principal
from event_relay.oauth_preflight import example
from event_relay.sources import SourceRecord, envelope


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
        test.assertEqual(rpc("initialize")[1]["result"]["capabilities"], {"events": {}, "tools": {}})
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


class SessionWebhookEndToEnd(unittest.TestCase):
    def test_scoped_completion_replay_conflict_and_rate_over_shared_route(self):
        callback = "https://subscriber.example.invalid/fixture"
        source_key, callback_key = b"w" * 32, b"c" * 32
        received = []

        def accept(url, raw, headers):
            self.assertEqual(url, callback)
            self.assertEqual(headers["webhook-signature"],
                             signed(callback_key, headers["webhook-id"], headers["webhook-timestamp"], raw))
            packet = json.loads(raw)
            if packet.get("type") == "verification":
                return 200, json.dumps({"challenge": packet["challenge"]}).encode()
            received.append(packet)
            return 204, b""

        config = {"oauth": example(), "callback": callback, "sources": [
            {"name": "coding", "kind": "session_webhook", "select": ["package-a", "session-a"]},
        ]}
        payload = {"package": "package-a", "session_id": "session-a", "turn_id": "turn-a", "outcome": "success"}
        with compose_fixture(config, callback_transport=accept,
                             source_keys={"coding": source_key}) as (endpoint, registry):
            owner = endpoint.oauth.authenticate(["Bearer synthetic-fixture"])
            endpoint.dispatch("events/subscribe", {"name": "relay.source.v1", "arguments": {"source": "coding"},
                              "delivery": {"mode": "webhook", "url": callback,
                                           "secret": "whsec_" + base64.b64encode(callback_key).decode()}}, owner, authenticated=True)
            handler = fixture_webhook_handler(endpoint, registry, owner, "coding")

            def send(message, data=payload, *, key=source_key):
                raw = json.dumps({"type": "session.finished", "timestamp": "2026-12-15T00:00:00Z",
                                  "payload": data}).encode()
                timestamp = str(int(time.time()))
                return memory_request(handler, "/webhooks/coding", raw, {
                    "webhook-id": message, "webhook-timestamp": timestamp,
                    "webhook-signature": signed(key, message, timestamp, raw),
                })[0]

            self.assertEqual(send("invalid", key=b"x" * 32), 401)
            self.assertEqual(send("foreign", payload | {"session_id": "session-b"}), 403)
            self.assertEqual(send("untyped", payload | {"prompt": "not accepted"}), 400)
            self.assertEqual(send("one"), 202)
            self.assertEqual(send("retry"), 200)
            self.assertEqual(send("conflict", payload | {"outcome": "failure"}), 409)
            self.assertEqual(len(received), 1)
            self.assertEqual(received[0]["data"]["producer"]["payload"], payload)
            for turn in range(13):
                self.assertEqual(send(f"extra-{turn}", payload | {"turn_id": f"turn-{turn}"}), 202)
            self.assertEqual(send("burst", payload | {"turn_id": "burst"}), 429)


class ScopedBearerEndToEnd(unittest.TestCase):
    def test_oauth_grant_filters_event_discovery_and_dispatch(self):
        fixture = example()
        owner = "_fixture-subject-12345"
        record = SourceRecord("relay_test", "fixture-event", "2026-01-01T00:00:00Z", {})
        payload, _ = envelope(owner, "ha", record)
        self.assertEqual(payload["source"], "ha")
        with self.assertRaises(Rejected):
            envelope("../unsafe", "ha", record)
        access = OAuthResource(
            issuer=fixture["issuer"], resource=fixture["resource"], metadata_url=fixture["metadata_url"],
            owners={owner: {"ha"}}, event_grants={owner: {"relay.source.v1"}},
            introspect=lambda token: (fixture["claims"] | {"sub": owner}) if token == "synthetic-oauth" else {},
        )
        endpoint = EventEndpoint(":memory:", oauth=access)
        self.addCleanup(endpoint.db.close)

        def rpc(method, params=None):
            status, response = memory_request(handler_for(endpoint), "/mcp", json.dumps({
                "jsonrpc": "2.0", "id": 1, "method": method, "params": params or {},
            }).encode(), {"Authorization": "Bearer synthetic-oauth"})
            self.assertEqual(status, 200)
            return json.loads(response)

        events = rpc("events/list")["result"]["events"]
        self.assertEqual([event["name"] for event in events], ["relay.source.v1"])
        result = rpc("events/subscribe", {"name": "session.finished", "arguments": {"source": "ha"},
                     "delivery": {"mode": "webhook", "url": "https://subscriber.example.invalid/events",
                                  "secret": "unused"}})
        self.assertEqual(result["error"]["code"], -32001)
    def test_owner_event_and_source_permissions_at_http_boundary(self):
        token_a, token_b = "a" * 32, "b" * 32
        access = ScopedBearer([
            {"owner": "owner-a", "token": token_a, "sources": ["ha"], "events": ["relay.source.v1"]},
            {"owner": "owner-b", "token": token_b, "sources": ["coding"], "events": ["session.finished"]},
        ])
        callback = "https://subscriber.example.invalid/fixture"
        received = []

        def accept(url, body, headers):
            self.assertEqual(url, callback)
            self.assertIn("webhook-signature", headers)
            packet = json.loads(body)
            if packet.get("type") == "verification":
                return 200, json.dumps({"challenge": packet["challenge"]}).encode()
            received.append(packet)
            return 204, b""

        endpoint = EventEndpoint(":memory:", oauth=access, approved_url=callback, callback_transport=accept)
        self.addCleanup(endpoint.db.close)

        def rpc(token, method, params=None):
            status, response = memory_request(handler_for(endpoint), "/mcp", json.dumps({
                "jsonrpc": "2.0", "id": 1, "method": method, "params": params or {},
            }).encode(), {"Authorization": "Bearer " + token})
            return status, json.loads(response) if response else {}

        self.assertEqual(rpc("z" * 32, "events/list")[0], 401)
        for token, name in ((token_a, "relay.source.v1"), (token_b, "session.finished")):
            self.assertEqual([entry["name"] for entry in rpc(token, "events/list")[1]["result"]["events"]],
                             [name])
        delivery = {"mode": "webhook", "url": callback,
                    "secret": "whsec_" + base64.b64encode(b"c" * 32).decode()}
        allowed = {"name": "relay.source.v1", "arguments": {"source": "ha"}, "delivery": delivery}
        for token, params in ((token_b, allowed),
                              (token_a, allowed | {"name": "session.finished"}),
                              (token_a, allowed | {"arguments": {"source": "coding"}})):
            self.assertEqual(rpc(token, "events/subscribe", params)[1]["error"]["code"], -32001)
        self.assertIn("id", rpc(token_a, "events/subscribe", allowed)[1]["result"])
        self.assertEqual(endpoint.list_subscriptions(access.authenticate(["Bearer " + token_b])), [])
        record = {"source": "ha", "id": "test", "timestamp": "2026-12-15T00:00:00Z"}
        with self.assertRaises(Rejected):
            endpoint.receive_source("owner-b", record)
        endpoint.receive_source("owner-a", record)
        endpoint.receive_source("owner-a", record)
        self.assertEqual(len(received), 1)


class SignedRelayEndToEnd(unittest.TestCase):
    def test_owner_lifecycle_through_both_http_handlers(self):
        exercise(self, memory_request)
