from collections import deque
import json
import unittest

from event_relay.core import Rejected
from event_relay.fixture_runtime import compose_fixture
from event_relay.oauth_preflight import example
from event_relay.source_ha import HAEventSubscription, HomeAssistantSource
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
