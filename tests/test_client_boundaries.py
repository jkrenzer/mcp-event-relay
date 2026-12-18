from collections import deque
import base64
import json
import unittest

from event_relay.core import Rejected
from event_relay.fixture_runtime import compose_fixture
from event_relay.oauth_preflight import example
from event_relay.source_ha import HAEventAllowlist, HAEventSubscription, HomeAssistantSource
from event_relay.source_mqtt import BrokerMessage, MQTTSource, MQTTSubscription
from event_relay.sources import Feed, SourceRegistry


class FakeWebSocket:
    def __init__(self, frames):
        self.frames = deque(frames)
        self.sent = []
        self.closed = False

    def recv(self, timeout):
        if not self.frames:
            raise TimeoutError
        frame = self.frames.popleft()
        if isinstance(frame, Exception):
            raise frame
        return json.dumps(frame)

    def send(self, message):
        self.sent.append(json.loads(message))

    def close(self):
        self.closed = True


class FakeBroker:
    def __init__(self, frames, grant=(1,)):
        self.frames = deque(frames)
        self.calls = []
        self.grant = grant

    def subscribe(self, topics, *, qos, timeout):
        self.calls.append(("subscribe", topics, qos))
        return self.grant

    def receive(self, *, timeout):
        if not self.frames:
            return None
        frame = self.frames.popleft()
        if isinstance(frame, Exception):
            raise frame
        return frame

    def unsubscribe(self, topics, *, timeout):
        self.calls.append(("unsubscribe", topics))

    def disconnect(self):
        self.calls.append(("disconnect",))


class ClientBoundaryTests(unittest.TestCase):
    def test_ha_incoming_event_is_logged_without_payload(self):
        greeting = [{"type": "auth_required"}, {"type": "auth_ok"},
                    {"type": "result", "id": 1, "success": True}]
        event = {"type": "event", "id": 1,
                 "event": {"event_type": "other_event", "data": {"secret_payload": "private"}}}
        subscription = HAEventSubscription(
            FakeWebSocket(greeting + [event]), "synthetic-token",
            allowlist=HAEventAllowlist(["expected_event"]), source_name="ha-test")
        with self.assertLogs("relay", level="DEBUG") as output:
            self.assertIsNone(subscription.read())
        logs = "\n".join(output.output)
        self.assertIn("[HomeAssistant] incoming event source=ha-test event_type=other_event", logs)
        self.assertIn("[HomeAssistant] event filter result source=ha-test event_type=other_event matched=False", logs)
        self.assertNotIn("private", logs)
        subscription.close()

    def test_ha_auth_subscribe_filter_reconnect_and_unsubscribe(self):
        greeting = [{"type": "auth_required"}, {"type": "auth_ok"},
                    {"type": "result", "id": 1, "success": True}]
        event = {"event_type": "state_changed", "time_fired": "2026-12-13T23:15:00.123+01:00",
                 "context": {"id": "ha-1"}, "data": {"entity_id": "sensor.fixture"}}
        frame = {"type": "event", "id": 1, "event": event}
        first = FakeWebSocket(greeting + [frame | {"id": 99}, frame, EOFError()])
        second = FakeWebSocket(greeting + [
            frame | {"event": event | {"data": {"entity_id": "sensor.other"}}}, frame,
            {"type": "result", "id": 2, "success": True},
        ])
        sockets = deque([first, second])
        registry = SourceRegistry()
        self.addCleanup(registry.close)
        registry.register("fixture-owner", "ha", HomeAssistantSource({"sensor.fixture"}))
        values = []
        feed = Feed(lambda: HAEventSubscription(sockets.popleft(), "fixture-ha-token"))
        for now in (0, 1, 2, 2.5):
            feed.step(now, lambda raw: registry.ingest("fixture-owner", "ha", raw, values.append))
        self.assertEqual(len(sockets), 1)
        for now in (3, 4):
            feed.step(now, lambda raw: registry.ingest("fixture-owner", "ha", raw, values.append))
        feed.close()
        self.assertEqual(len(values), 1)
        self.assertEqual(values[0]["timestamp"], "2026-12-13T22:15:00.123000Z")
        self.assertEqual(values[0]["producer"]["payload"], event)
        for sock in (first, second):
            self.assertTrue(sock.closed)
            self.assertEqual(sock.sent, [
                {"type": "auth", "access_token": "fixture-ha-token"},
                {"id": 1, "type": "subscribe_events", "event_type": "state_changed"},
                {"id": 2, "type": "unsubscribe_events", "subscription": 1},
            ])
        denied = FakeWebSocket([{"type": "auth_required"}, {"type": "auth_invalid"}])
        with self.assertRaises(Rejected):
            HAEventSubscription(denied, "fixture-ha-token")
        self.assertTrue(denied.closed)
        self.assertEqual(len(denied.sent), 1)

    def test_ha_event_allowlist_selects_exact_or_single_prefix_subscription(self):
        for entries in ("relay_test", ["*"], ["relay**"], [None], ["a", "a"], ["x" * 65]):
            with self.subTest(entries=entries), self.assertRaises(ValueError):
                HAEventAllowlist(entries)
        empty = FakeWebSocket([])
        HAEventSubscription(empty, "fixture", allowlist=HAEventAllowlist([]))
        self.assertTrue(empty.closed)
        self.assertEqual(empty.sent, [])
        greeting = [{"type": "auth_required"}, {"type": "auth_ok"}]
        accept = lambda identifier: {"type": "result", "id": identifier, "success": True}
        event = lambda identifier, name: {
            "type": "event", "id": identifier, "event": {"event_type": name},
        }
        exact = FakeWebSocket(greeting + [accept(1), event(1, "relay_first"), accept(2),
                                         event(1, "relay_second"), event(2, "relay_second")])
        subscription = HAEventSubscription(exact, "fixture",
                                           allowlist=HAEventAllowlist(["relay_second", "relay_first"]))
        self.assertEqual([frame["event_type"] for frame in exact.sent[1:]], ["relay_first", "relay_second"])
        self.assertIsNotNone(subscription.read())
        self.assertIsNone(subscription.read())
        self.assertIsNotNone(subscription.read())
        subscription.close()
        self.assertEqual([frame["subscription"] for frame in exact.sent[-2:]], [1, 2])

        prefix = FakeWebSocket(greeting + [accept(1), event(1, "other"), event(1, "relay_test")])
        subscription = HAEventSubscription(prefix, "fixture",
                                           allowlist=HAEventAllowlist(["relay_*", "relay_test"]))
        self.assertEqual(prefix.sent[1:], [{"id": 1, "type": "subscribe_events"}])
        self.assertIsNone(subscription.read())
        self.assertIsNotNone(subscription.read())
        self.assertIsNone(subscription.read())
        subscription.close()

    def test_ha_unsubscribe_waits_for_every_ack_even_with_interleaved_frames(self):
        names = ["relay_one", "relay_two", "relay_three", "relay_four"]
        greeting = [{"type": "auth_required"}, {"type": "auth_ok"}]
        subscribe_acks = [{"type": "result", "id": index, "success": True}
                          for index in range(1, len(names) + 1)]
        unsubscribe_acks = [
            {"type": "event", "id": 1, "event": {"event_type": "relay_four"}},
            {"type": "result", "id": 7, "success": True},
            {"type": "result", "id": 5, "success": True},
            {"type": "result", "id": 8, "success": True},
            {"type": "result", "id": 6, "success": True},
        ]
        socket = FakeWebSocket(greeting + subscribe_acks + unsubscribe_acks)
        subscription = HAEventSubscription(socket, "fixture-token", allowlist=HAEventAllowlist(names))
        subscription.close()
        unsubscribes = [item for item in socket.sent if item["type"] == "unsubscribe_events"]
        self.assertEqual([(item["id"], item["subscription"]) for item in unsubscribes],
                         [(5, 1), (6, 2), (7, 3), (8, 4)])
        self.assertTrue(socket.closed)

    def test_ha_unsubscribe_rejected_ack_still_closes_socket(self):
        socket = FakeWebSocket([{"type": "auth_required"}, {"type": "auth_ok"},
                                {"type": "result", "id": 1, "success": True},
                                {"type": "result", "id": 2, "success": False}])
        subscription = HAEventSubscription(socket, "fixture-token")
        subscription.close()
        self.assertTrue(socket.closed)

    def test_ha_auth_failure_reconnects_without_stopping_the_runtime(self):
        denied = FakeWebSocket([{"type": "auth_required"}, {"type": "auth_invalid"}])
        available = FakeWebSocket([{"type": "auth_required"}, {"type": "auth_ok"},
                                   {"type": "result", "id": 1, "success": True}, TimeoutError()])
        sockets = deque([denied, available])
        feed = Feed(lambda: HAEventSubscription(sockets.popleft(), "fixture-token"))
        self.assertTrue(feed.step(0, lambda _raw: None))
        self.assertTrue(denied.closed)
        self.assertFalse(feed.step(0.9, lambda _raw: None))
        self.assertFalse(feed.step(1.0, lambda _raw: None))
        self.assertFalse(sockets)
        feed.close()
        self.assertTrue(available.closed)

    def test_ha_allowed_custom_event_decodes_and_deduplicates(self):
        registry = SourceRegistry()
        self.addCleanup(registry.close)
        registry.register("fixture-owner", "ha", HomeAssistantSource(
            allowlist=HAEventAllowlist(["relay_*", "relay_test"])))
        event = {"event_type": "relay_test", "time_fired": "2026-12-13T21:15:00Z",
                 "context": {"id": "test"}, "data": {"marker": "synthetic"}}
        frame = {"type": "event", "id": 1, "event": event}
        delivered = []
        for message in (frame | {"event": event | {"event_type": "other"}}, frame, frame | {"id": 2}):
            registry.ingest("fixture-owner", "ha", json.dumps(message).encode(), delivered.append)
        self.assertEqual(len(delivered), 1)
        self.assertEqual(delivered[0]["type"], "ha.event")
        self.assertEqual(delivered[0]["producer"]["payload"], event)

    def test_ha_allowed_event_reaches_scoped_callback_once(self):
        receipts = []
        callback = "https://subscriber.example.invalid/ha"

        def receive(destination, body, headers):
            self.assertEqual(destination, callback)
            self.assertIn("webhook-signature", headers)
            packet = json.loads(body)
            if packet.get("type") == "verification":
                return 200, json.dumps({"challenge": packet["challenge"]}).encode()
            receipts.append(packet)
            return 204, b""

        config = {"oauth": example(), "callback": callback, "sources": [
            {"name": "ha", "kind": "ha_events", "select": ["relay_*", "relay_test"]},
        ]}
        with compose_fixture(config, callback_transport=receive) as (endpoint, registry):
            owner = endpoint.oauth.authenticate(["Bearer synthetic-fixture"])
            delivery = {"mode": "webhook", "url": callback}
            params = {"name": "relay.source.v1", "arguments": {"source": "ha"}}
            endpoint.dispatch("events/subscribe", params | {"delivery": delivery | {
                "secret": "whsec_" + base64.b64encode(b"k" * 32).decode(),
            }}, owner, authenticated=True)
            event = {"event_type": "relay_test", "time_fired": "2026-12-13T21:15:00Z",
                     "context": {"id": "test"}, "data": {"marker": "synthetic"}}
            frame = {"type": "event", "id": 1, "event": event}

            def produce(message):
                return registry.ingest(owner.owner, "ha", json.dumps(message).encode(),
                                       lambda item: endpoint.receive_source(owner.owner, item))

            produce(frame | {"event": event | {"event_type": "other"}})
            produce(frame)
            produce(frame | {"id": 2})
            self.assertEqual(len(receipts), 1)
            endpoint.dispatch("events/unsubscribe", params | {"delivery": delivery}, owner, authenticated=True)
            produce(frame | {"event": event | {"data": {"marker": "after-unsubscribe"}}})
            self.assertEqual(len(receipts), 1)

    def test_mqtt_exact_qos_ack_no_publish_and_reconnect(self):
        topics = ("fixture/state",)
        payload = b'{"id":"message","timestamp":"2026-12-13T21:00:00Z","payload":{"state":"on"}}'
        frame = BrokerMessage(topics[0], payload, False)
        first = FakeBroker([BrokerMessage("other", payload, False), frame, OSError("disconnect")])
        second = FakeBroker([BrokerMessage(topics[0], payload, True), frame])
        brokers = deque([first, second])
        registry = SourceRegistry()
        self.addCleanup(registry.close)
        registry.register("fixture-owner", "mqtt", MQTTSource(topics))
        values = []
        feed = Feed(lambda: MQTTSubscription(brokers.popleft(), topics))
        for now in (0, 1, 2, 2.5, 3, 4):
            feed.step(now, lambda raw: registry.ingest("fixture-owner", "mqtt", raw, values.append))
        feed.close()
        self.assertEqual(len(values), 1)
        for broker in (first, second):
            self.assertEqual(broker.calls, [("subscribe", topics, 1), ("unsubscribe", topics),
                                            ("disconnect",)])
        denied = FakeBroker([frame], grant=(128,))
        with self.assertRaises(Rejected):
            MQTTSubscription(denied, topics)
        self.assertEqual(denied.calls[-1], ("disconnect",))
        scoped = MQTTSubscription(FakeBroker([BrokerMessage(topics[0], b"x" * 2049, False)]), topics)
        with self.assertRaises(Rejected):
            scoped.read()
        scoped.close()

    def test_offline_runtime_defaults_and_validation(self):
        config = {"oauth": example(), "sources": [], "callback": None}
        with compose_fixture(config) as (endpoint, registry):
            principal = endpoint.oauth.authenticate(["Bearer synthetic-fixture"])
            self.assertEqual(principal.sources, frozenset())
            with self.assertRaises(Rejected):
                registry.ingest("fixture-owner", "missing", b"{}", self.fail)
            with self.assertRaises(Rejected):
                endpoint.oauth.authenticate(["Bearer real-token"])
        source = {"name": "mqtt", "kind": "mqtt", "select": ["fixture/state"]}
        with compose_fixture(config | {"sources": [source]}) as (endpoint, registry):
            self.assertEqual(endpoint.oauth.authenticate(["Bearer synthetic-fixture"]).sources, {"mqtt"})
        for invalid in (
            {"sources": [source, source]}, {"sources": [source | {"select": ["#"]}]},
            {"callback": "https://broker.example.invalid/callback"},
            {"callback": "https://not-a-fixture.example.com/callback"},
        ):
            with self.assertRaises(ValueError), compose_fixture(config | invalid):
                self.fail("misconfigured fixture started")
