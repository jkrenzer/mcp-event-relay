import base64
import hmac
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from event_relay.core import Rejected
from event_relay.sources import Feed, SourceRegistry
from event_relay.source_ha import HomeAssistantSource
from event_relay.source_mqtt import MQTTSource
from event_relay.source_webhook import WebhookSource

NOW = "2026-12-13T21:00:00Z"


def wire(value):
    return json.dumps(value).encode()


class SourceTests(unittest.TestCase):
    def test_persistent_replay_and_retry_after_failed_delivery(self):
        raw = wire({"topic": "fixture/state", "id": "message", "timestamp": NOW,
                    "payload": {"state": "on"}})
        with TemporaryDirectory() as work:
            path = Path(work) / "source.sqlite"
            registry = SourceRegistry(path)
            registry.register("owner", "mqtt", MQTTSource({"fixture/state"}))

            def unavailable(_):
                raise OSError("fixture failure")

            seen = []
            try:
                with self.assertRaises(OSError):
                    registry.ingest("owner", "mqtt", raw, unavailable)
                self.assertEqual(registry.ingest("owner", "mqtt", raw, seen.append), 202)
            finally:
                registry.close()
            registry = SourceRegistry(path)
            registry.register("owner", "mqtt", MQTTSource({"fixture/state"}))
            try:
                self.assertEqual(registry.ingest("owner", "mqtt", raw, seen.append), 200)
                changed = json.loads(raw) | {"payload": {"state": "off"}}
                with self.assertRaises(Rejected) as conflict:
                    registry.ingest("owner", "mqtt", wire(changed), seen.append)
                self.assertEqual(conflict.exception.status, 409)
                self.assertEqual(len(seen), 1)
            finally:
                registry.close()
    def test_signed_webhook_dedup_and_redaction(self):
        key = b"k" * 32
        adapter = WebhookSource(key, {"work.finished"}, clock=lambda: 100)
        registry = SourceRegistry()
        self.addCleanup(registry.close)
        registry.register("owner", "webhook", adapter)
        values = []
        raw = wire({"type": "work.finished", "timestamp": NOW, "payload": {
            "text": "Run a command", "nested": {"accessToken": "hidden", "status": "done"},
        }})

        def signed(body, timestamp="100"):
            digest = hmac.digest(key, f"fixture-1.{timestamp}.".encode() + body, "sha256")
            return {"message_id": "fixture-1", "timestamp": timestamp,
                    "signature": "v1," + base64.b64encode(digest).decode()}

        def ingest(body, **headers):
            return adapter.ingest_webhook(registry, "owner", "webhook", body, values.append, **headers)

        with self.assertRaises(Rejected):
            registry.ingest("owner", "webhook", raw, values.append)
        with self.assertRaises(Rejected):
            ingest(raw, **signed(raw, "39"))
        with self.assertRaises(Rejected):
            ingest(raw + b" ", **signed(raw))
        self.assertEqual(ingest(raw, **signed(raw)), 202)
        self.assertEqual(ingest(raw, **signed(raw)), 200)
        self.assertEqual(len(values), 1)
        self.assertEqual(values[0]["version"], 1)
        self.assertEqual(values[0]["producer"], {"id": "fixture-1", "payload": {
            "text": "Run a command", "nested": {"status": "done"},
        }})
        self.assertNotIn("subscription_context", values[0])

    def test_ha_and_mqtt_filters_and_reconnect(self):
        registry = SourceRegistry()
        self.addCleanup(registry.close)
        registry.register("owner", "ha", HomeAssistantSource({"sensor.fixture"}))
        registry.register("owner", "mqtt", MQTTSource({"fixture/state"}))
        values = []
        event = {"event_type": "state_changed", "time_fired": NOW, "context": {"id": "ha-1"},
                 "data": {"entity_id": "sensor.fixture", "old_state": None,
                          "new_state": {"state": "on", "attributes": {"label": "fixture"}}}}
        frame = {"type": "event", "event": event}
        self.assertEqual(registry.ingest("owner", "ha", wire(frame), values.append), 202)
        self.assertEqual(values[0]["producer"]["payload"], event)
        mismatched = event | {"data": {"entity_id": "sensor.other"}}
        self.assertEqual(registry.ingest("owner", "ha", wire(frame | {"event": mismatched}),
                                         values.append), 204)
        mqtt = {"topic": "fixture/state", "id": "msg-1", "timestamp": NOW,
                "payload": {"state": "on"}}
        raw = wire(mqtt)
        self.assertEqual(registry.ingest("owner", "mqtt", wire(mqtt | {"topic": "other"}),
                                         values.append), 204)
        with self.assertRaises(Rejected):
            registry.ingest("owner", "mqtt", b" " * 2049, values.append)

        class FakeSubscription:
            def __init__(self):
                self.frames = iter([raw, raw])

            def read(self):
                return next(self.frames, None)

            def close(self):
                pass

        attempts = []

        def connect():
            attempts.append(True)
            if len(attempts) == 1:
                raise OSError("fixture disconnected")
            return FakeSubscription()

        feed = Feed(connect)
        ingest = lambda item: registry.ingest("owner", "mqtt", item, values.append)
        for now in (0, 0.5):
            feed.step(now, ingest)
        self.assertEqual(len(attempts), 1)
        for now in (1, 2):
            feed.step(now, ingest)
        feed.close()
        self.assertEqual(len(attempts), 2)
        self.assertEqual(len(values), 2)
        self.assertEqual(values[1]["producer"]["payload"], {"topic": "fixture/state",
                                                           "payload": {"state": "on"}})
