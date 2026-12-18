import base64
from contextlib import closing
import hashlib
import hmac
import json
from pathlib import Path
import sqlite3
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

    def test_ha_feed_retries_one_failed_delivery_without_losing_source_connection(self):
        class FakeSubscription:
            def __init__(self):
                self.frames = iter([b"one", b"two"])
                self.closed = False

            def read(self):
                return next(self.frames, None)

            def close(self):
                self.closed = True

        subscription = FakeSubscription()
        connects = []
        feed = Feed(lambda: connects.append(True) or subscription)
        attempts = []

        def accept(raw):
            attempts.append(raw)
            if len(attempts) == 1:
                raise OSError("temporary callback failure")

        self.assertTrue(feed.step(0, accept))
        self.assertEqual(connects, [True])
        self.assertFalse(feed.step(0.9, accept))
        self.assertFalse(feed.step(1.0, accept))
        self.assertEqual(attempts, [b"one", b"one"])
        self.assertFalse(feed.step(1.1, accept))
        self.assertEqual(attempts[-1], b"two")
        self.assertEqual(connects, [True])
        feed.close()
        self.assertTrue(subscription.closed)

    def test_source_dedup_window_stays_bounded_without_stalling_new_events(self):
        registry = SourceRegistry()
        self.addCleanup(registry.close)
        registry.register("owner", "mqtt", MQTTSource({"fixture/state"}))
        delivered = []
        for index in range(140):
            raw = wire({"topic": "fixture/state", "id": f"message-{index}",
                        "timestamp": NOW, "payload": {"state": str(index)}})
            self.assertEqual(registry.ingest("owner", "mqtt", raw, delivered.append), 202)
        self.assertEqual(len(delivered), 140)
        self.assertEqual(registry._db.execute("SELECT count(*) FROM source_seen").fetchone()[0], 128)

    def test_source_seen_eviction_does_not_lock_receipt_writer(self):
        with TemporaryDirectory() as work:
            path = Path(work) / "relay.sqlite"
            registry = SourceRegistry(path)
            try:
                registry.register("owner", "mqtt", MQTTSource({"fixture/state"}))
                for index in range(128):
                    raw = wire({"topic": "fixture/state", "id": f"message-{index}",
                                "timestamp": NOW, "payload": {"state": str(index)}})
                    registry.ingest("owner", "mqtt", raw, lambda _event: None)
                with closing(sqlite3.connect(path)) as writer:
                    writer.execute("CREATE TABLE receipts (event TEXT PRIMARY KEY)")
                    writer.commit()

                def deliver(event):
                    with closing(sqlite3.connect(path, timeout=0.1)) as writer:
                        writer.execute("INSERT INTO receipts VALUES (?)", (event["id"],))
                        writer.commit()

                raw = wire({"topic": "fixture/state", "id": "message-128",
                            "timestamp": NOW, "payload": {"state": "128"}})
                self.assertEqual(registry.ingest("owner", "mqtt", raw, deliver), 202)
                self.assertEqual(registry._db.execute("SELECT count(*) FROM receipts").fetchone()[0], 1)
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

    def test_signed_webhook_replay_window_is_retained_and_capacity_fails_closed(self):
        key = b"r" * 32
        now = [100]
        adapter = WebhookSource(key, {"work.finished"}, clock=lambda: now[0])
        registry = SourceRegistry(max_webhook_replay=1)
        self.addCleanup(registry.close)
        registry.register("owner", "webhook", adapter)
        values = []

        def signed(body, message_id, timestamp):
            digest = hmac.digest(key, f"{message_id}.{timestamp}.".encode() + body, "sha256")
            return {"message_id": message_id, "timestamp": str(timestamp),
                    "signature": "v1," + base64.b64encode(digest).decode()}

        first = wire({"type": "work.finished", "timestamp": NOW, "payload": {"state": "one"}})
        second = wire({"type": "work.finished", "timestamp": NOW, "payload": {"state": "two"}})
        self.assertEqual(adapter.ingest_webhook(registry, "owner", "webhook", first, values.append,
                                                **signed(first, "receipt-one", 100)), 202)
        self.assertEqual(adapter.ingest_webhook(registry, "owner", "webhook", first, values.append,
                                                **signed(first, "receipt-one", 100)), 200)
        with self.assertRaises(Rejected) as full:
            adapter.ingest_webhook(registry, "owner", "webhook", second, values.append,
                                   **signed(second, "receipt-two", 100))
        self.assertEqual(full.exception.status, 503)
        now[0] = 161
        with self.assertRaises(Rejected) as expired:
            adapter.ingest_webhook(registry, "owner", "webhook", first, values.append,
                                   **signed(first, "receipt-one", 100))
        self.assertEqual(expired.exception.status, 401)
        self.assertEqual(adapter.ingest_webhook(registry, "owner", "webhook", second, values.append,
                                                **signed(second, "receipt-two", 161)), 202)
        self.assertEqual(len(values), 2)

    def test_signed_replay_identity_is_scoped_by_owner_and_source(self):
        now = 100
        first = WebhookSource(b"a" * 32, {"ha.event"}, clock=lambda: now)
        second = WebhookSource(b"b" * 32, {"ha.event"}, clock=lambda: now)
        registry = SourceRegistry()
        self.addCleanup(registry.close)
        registry.register("owner-a", "ha-radius-wake", first)
        registry.register("owner-b", "radius-canary", second)
        accepted = []

        def signed(adapter, key, body):
            message_id, timestamp = "shared-message-id", str(now)
            digest = hmac.digest(key, f"{message_id}.{timestamp}.".encode() + body, "sha256")
            return adapter.ingest_webhook(
                registry, "owner-a" if adapter is first else "owner-b",
                "ha-radius-wake" if adapter is first else "radius-canary", body, accepted.append,
                message_id=message_id, timestamp=timestamp,
                signature="v1," + base64.b64encode(digest).decode(),
            )

        body = wire({"type": "ha.event", "timestamp": NOW, "payload": {
            "event_type": "ha.reminder", "data": {"state": "on"},
        }})
        self.assertEqual(signed(first, b"a" * 32, body), 202)
        self.assertEqual(signed(second, b"b" * 32, body), 202)
        self.assertEqual(signed(first, b"a" * 32, body), 200)
        self.assertEqual(signed(second, b"b" * 32, body), 200)
        self.assertEqual([item["source"] for item in accepted], ["ha-radius-wake", "radius-canary"])

    def test_scoped_replay_receipt_does_not_alias_another_sources_legacy_id(self):
        now = 100
        first = WebhookSource(b"a" * 32, {"ha.event"}, clock=lambda: now)
        second = WebhookSource(b"b" * 32, {"ha.event"}, clock=lambda: now)
        registry = SourceRegistry()
        self.addCleanup(registry.close)
        registry.register("owner-a", "source-a", first)
        registry.register("owner-b", "source-b", second)
        accepted = []
        body = wire({"type": "ha.event", "timestamp": NOW,
                     "payload": {"event_type": "ha.reminder", "data": {"state": "on"}}})

        def signed(adapter, owner, source, key, message_id):
            timestamp = str(now)
            digest = hmac.digest(key, f"{message_id}.{timestamp}.".encode() + body, "sha256")
            return adapter.ingest_webhook(
                registry, owner, source, body, accepted.append,
                message_id=message_id, timestamp=timestamp,
                signature="v1," + base64.b64encode(digest).decode(),
            )

        self.assertEqual(signed(first, "owner-a", "source-a", b"a" * 32, "first-id"), 202)
        # This equals the old unprefixed scoped storage key for the first route.
        legacy_collision = hashlib.sha256(json.dumps(
            ["owner-a", "source-a", "first-id"], separators=(",", ":"), ensure_ascii=True,
        ).encode("ascii")).hexdigest()
        self.assertEqual(signed(second, "owner-b", "source-b", b"b" * 32,
                                legacy_collision), 202)
        self.assertEqual(len(accepted), 2)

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
