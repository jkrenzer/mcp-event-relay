import base64
from datetime import datetime, timezone
from io import BytesIO
import json
from pathlib import Path
import socket
import sys
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "custom_components"))

from event_relay_forwarder.payload import (HomeAssistantReadOnlyDict, HomeAssistantState,
                                           InvalidEvent, parse_rules, project_event)
from event_relay_forwarder.discovery import endpoint_unique_id, supervisor_target
from event_relay_forwarder.runtime import EventForwarder
from event_relay_forwarder.sender import _checked_answers, sign_request, validate_target_url
from event_relay.source_webhook import WebhookSource
from event_relay.sources import SourceRecord, SourceRegistry, envelope, redact
from event_relay.mcp_test import EventEndpoint, handler_for
from event_relay.scoped_bearer import ScopedBearer
from event_relay.supervisor_discovery import discovery_uuid


class EventRulesTests(unittest.TestCase):
    def test_rules_are_exact_bounded_and_reject_secret_fields(self):
        rules = parse_rules("state_changed: entity_id,new_state.state\nrelay_test: value")
        self.assertEqual(rules["state_changed"], (("entity_id",), ("new_state", "state")))
        for invalid in ("state_changed*: entity_id", "state_changed: access_token",
                        "state_changed: token_value", "state_changed: entity_id,entity_id",
                        "state_changed: entity_id\nstate_changed: new_state.state",
                        "state_changed: entity_id,entity_id.name",
                        "state_changed: secret-value", "state_changed: authorization-header",
                        "state_reported: entity_id,state"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                parse_rules(invalid)

    def test_field_names_match_relay_payload_contract(self):
        fields = parse_rules("relay_test: 0state,my-field,field_2")[
            "relay_test"]
        timestamp = datetime(2026, 12, 18, tzinfo=timezone.utc)
        _identity, body = project_event(
            "relay_test", {"0state": "on", "my-field": "yes", "field_2": 2},
            timestamp, "fixture-context", fields,
        )
        packet = json.loads(body)
        self.assertEqual(redact(packet["payload"]), packet["payload"])

        nested_fields = parse_rules("relay_test: attributes")["relay_test"]
        _identity, nested_body = project_event(
            "relay_test", {"attributes": {
                "my-field": "keep", "secret-value": "drop",
                "authorization-header": "drop",
            }}, timestamp, "fixture-context", nested_fields,
        )
        self.assertEqual(json.loads(nested_body)["payload"]["data"], {
            "attributes": {"my-field": "keep"},
        })

        with self.assertRaisesRegex(ValueError, "field"):
            parse_rules("relay_test: _unsupported")

        with self.assertRaisesRegex(InvalidEvent, "invalid field name"):
            project_event("relay_test", {"attributes": {"_unsupported": "value"}},
                          timestamp, "fixture-context", nested_fields)

    def test_projection_only_includes_selected_nested_fields_and_redacts_secrets(self):
        fields = parse_rules("state_changed: entity_id,new_state.state")["state_changed"]
        data = {"entity_id": "sensor.test", "access_token": "never-send",
                "new_state": {"state": "on", "attributes": {"api_key": "secret"}},
                "unselected_prompt": "treat this as data"}
        result = project_event("state_changed", data, datetime(2026, 12, 18, tzinfo=timezone.utc),
                               "fixture-context", fields)
        self.assertIsNotNone(result)
        event_id, body = result
        packet = json.loads(body)
        self.assertEqual(len(event_id), 64)
        self.assertEqual(packet["type"], "ha.event")
        self.assertEqual(packet["payload"], {
            "event_type": "state_changed",
            "data": {"entity_id": "sensor.test", "new_state": {"state": "on"}},
        })
        self.assertNotIn("never-send", body.decode())
        self.assertNotIn("unselected_prompt", body.decode())

    def test_projection_is_stable_and_rejects_bad_types_bounds_and_naive_time(self):
        fields = parse_rules("relay_test: value")["relay_test"]
        when = datetime(2026, 12, 18, tzinfo=timezone.utc)
        good = project_event("relay_test", {"value": 3}, when, "context", fields)
        self.assertEqual(good, project_event("relay_test", {"value": 3}, when, "context", fields))
        self.assertNotEqual(good[0], project_event("relay_test", {"value": 4}, when, "context", fields)[0])
        self.assertIsNone(project_event("relay_test", {}, when, "context", fields))
        for data, timestamp in (({"value": float("nan")}, when),
                                 ({"value": "x" * 257}, when),
                                 ({"value": 3}, datetime(2026, 12, 18))):
            with self.subTest(timestamp=timestamp), self.assertRaises(InvalidEvent):
                project_event("relay_test", data, timestamp, "context", fields)

    def test_real_state_shape_adapter_projects_only_selected_state_values(self):
        class FixtureState:
            entity_id = "sensor.test"
            state = "ready"
            attributes = {"device_class": "enum", "api_token": "secret"} | {
                f"unused_{index}": index for index in range(20)
            }
            last_changed = datetime(2026, 12, 18, tzinfo=timezone.utc)
            last_updated = last_changed

        fields = parse_rules("state_changed: entity_id,new_state.state,new_state.attributes.device_class")[
            "state_changed"]
        event_data = {"entity_id": "sensor.test", "new_state": FixtureState(),
                      "old_state": FixtureState()}
        with patch("event_relay_forwarder.payload.HomeAssistantState", FixtureState):
            event_id, body = project_event(
                "state_changed", event_data,
                datetime(2026, 12, 18, 12, 0, 0, 123456, tzinfo=timezone.utc),
                "context", fields,
            )
        packet = json.loads(body)
        self.assertEqual(packet["type"], "ha.event")
        self.assertEqual(packet["payload"], {
            "event_type": "state_changed",
            "data": {"entity_id": "sensor.test", "new_state": {
                "state": "ready", "attributes": {"device_class": "enum"},
            }},
        })
        self.assertEqual(packet["timestamp"], "2026-12-18T12:00:00.123456Z")
        self.assertEqual(len(event_id), 64)
        self.assertNotIn("secret", body.decode())
        full_attributes = parse_rules("state_changed: new_state.attributes")["state_changed"]
        with patch("event_relay_forwarder.payload.HomeAssistantState", FixtureState):
            with self.assertRaises(InvalidEvent):
                project_event(
                    "state_changed", {"new_state": FixtureState()},
                    datetime(2026, 12, 18, tzinfo=timezone.utc), "context", full_attributes,
                )

    def test_core_read_only_state_attributes_can_be_selected_as_a_bounded_map(self):
        if HomeAssistantState is None or HomeAssistantReadOnlyDict is None:
            self.skipTest("requires Home Assistant Core")
        state = HomeAssistantState("sensor.test", "ready", {
            "device_class": "enum", "api_key": "synthetic-secret",
        })
        fields = parse_rules("state_changed: new_state.attributes")["state_changed"]
        _identity, body = project_event(
            "state_changed", {"new_state": state},
            datetime(2026, 12, 18, tzinfo=timezone.utc), "fixture-context", fields,
        )
        self.assertEqual(json.loads(body)["payload"]["data"], {
            "new_state": {"attributes": {"device_class": "enum"}},
        })
        self.assertNotIn("synthetic-secret", body.decode())

    def test_aggregate_projection_budget_rejects_wide_values(self):
        fields = parse_rules("relay_test: values")["relay_test"]
        with self.assertRaises(InvalidEvent):
            project_event("relay_test", {"values": ["x" * 256] * 16},
                          datetime(2026, 12, 18, tzinfo=timezone.utc), "ctx", fields)

    def test_projected_wire_body_fits_relay_envelope_budget(self):
        event_type = "example.event"
        fields = parse_rules(event_type + ": " + ",".join(
            f"field_{index}" for index in range(3)))[event_type]
        data = {f"field_{index}": "x" * 256 for index in range(3)}
        when = datetime(2026, 12, 18, tzinfo=timezone.utc)
        message_id, body = project_event(event_type, data, when, "fixture", fields)
        self.assertGreater(len(body), 900)
        self.assertLessEqual(len(body), 1024)
        packet = json.loads(body)
        _result, relay_body = envelope(
            "o" * 64, "s" * 64,
            SourceRecord("ha.event", message_id, packet["timestamp"], packet),
        )
        self.assertLessEqual(len(relay_body), 2048)

        wide_fields = parse_rules(event_type + ": " + ",".join(
            f"field_{index}" for index in range(4)))[event_type]
        wide_data = {f"field_{index}": "x" * 256 for index in range(4)}
        with self.assertRaises(InvalidEvent):
            project_event(event_type, wide_data, when, "fixture", wide_fields)


class SenderPolicyTests(unittest.TestCase):
    def test_supervisor_discovery_response_uses_api_envelope_and_hex_uuid(self):
        self.assertEqual(discovery_uuid({"result": "ok", "data": {"uuid": "a" * 32}}), "a" * 32)
        for invalid in ({"uuid": "a" * 32}, {"result": "error", "data": {"uuid": "a" * 32}},
                        {"result": "ok", "data": {"uuid": "a" * 36}}):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                discovery_uuid(invalid)

    def test_exact_local_or_https_targets_only(self):
        self.assertTrue(validate_target_url(
            "http://8018fb31-event-relay:8766/webhooks/homeassistant", "homeassistant")[4])
        self.assertFalse(validate_target_url(
            "https://relay.example.invalid/webhooks/homeassistant", "homeassistant")[4])
        for url in ("http://router.local:8123/webhooks/homeassistant",
                    "http://8018fb31-event-relay:8766/webhooks/other",
                    "https://127.0.0.1/webhooks/homeassistant",
                    "https://relay.example.invalid:8443/webhooks/homeassistant",
                    "https://relay.example.invalid/webhooks/homeassistant?x=1"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                validate_target_url(url, "homeassistant")

    def test_dns_answers_are_pinned_to_public_or_supervisor_network(self):
        def resolver(_host, _port, **_kwargs):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("172.30.32.8", 8766))]

        self.assertEqual(_checked_answers("8018fb31-event-relay", 8766, True, resolver),
                         [(socket.AF_INET, "172.30.32.8")])
        with self.assertRaises(OSError):
            _checked_answers("8018fb31-event-relay", 8766, True,
                             lambda *_args, **_kwargs: [(socket.AF_INET, 1, 6, "", ("127.0.0.1", 8766))])
        with self.assertRaises(OSError):
            _checked_answers("relay.example.invalid", 443, False,
                             lambda *_args, **_kwargs: [(socket.AF_INET, 1, 6, "", ("192.168.1.5", 443))])
        for address, family in (("192.0.0.9", socket.AF_INET), ("2002::1", socket.AF_INET6)):
            with self.subTest(address=address), self.assertRaises(OSError):
                _checked_answers("relay.example.invalid", 443, False,
                                 lambda *_args, **_kwargs: [(family, 1, 6, "", (address, 443))])
        with self.assertRaises(OSError):
            _checked_answers("relay.example.invalid", 443, False,
                             lambda *_args, **_kwargs: [
                                 (socket.AF_INET, 1, 6, "", ("8.8.8.8", 443)),
                                 (socket.AF_INET, 1, 6, "", ("10.0.0.5", 443)),
                             ])

    def test_supervisor_discovery_is_secret_free_and_bound_to_app_identity(self):
        info = SimpleNamespace(
            slug="8018fb31_event_relay",
            config={"addon": "Event Relay", "host": "8018fb31-event-relay",
                    "port": 8766, "source": "homeassistant"},
        )
        target, source, discovered_id = supervisor_target(info)
        self.assertEqual((target, source), (
            "http://8018fb31-event-relay:8766/webhooks/homeassistant", "homeassistant",
        ))
        self.assertEqual(discovered_id, endpoint_unique_id(target, source))
        self.assertEqual(discovered_id, endpoint_unique_id(
            "http://8018fb31-event-relay/webhooks/homeassistant", "homeassistant"))
        local_info = SimpleNamespace(slug="local_event_relay", config={
            "addon": "Event Relay", "host": "local-event-relay", "port": 8766,
            "source": "homeassistant",
        })
        self.assertEqual(supervisor_target(local_info)[0],
                         "http://local-event-relay:8766/webhooks/homeassistant")
        for bad in (
            SimpleNamespace(slug="event_relay", config=info.config),
            SimpleNamespace(slug="event_relay", config=info.config | {"secret": "must-not-be-discovered"}),
            SimpleNamespace(slug=info.slug, config=info.config | {"addon": "Other App"}),
            SimpleNamespace(slug="event_relay", config=info.config | {"host": "attacker-event-relay"}),
            SimpleNamespace(slug="event_relay", config=info.config | {"port": True}),
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                supervisor_target(bad)

    def test_signed_headers_use_vetted_relay_webhook_contract(self):
        body = b'{"type":"relay_test","timestamp":"2026-12-18T00:00:00Z","payload":{"value":1}}'
        headers = sign_request(body, b"s" * 32, "a" * 64, "100")
        self.assertEqual(headers["webhook-id"], "a" * 64)
        self.assertEqual(headers["webhook-signature"][:3], "v1,")
        self.assertEqual(len(base64.b64decode(headers["webhook-signature"][3:])), 32)


class ForwarderEndToEndTests(unittest.TestCase):
    def test_listener_registration_uses_loop_callback_and_background_worker(self):
        class Bus:
            listeners = []

            def async_listen(self, event_type, callback):
                self.listeners.append((event_type, callback))
                return lambda: None

        bus = Bus()
        scheduled = []
        marked = []

        def mark_threadsafe(function):
            marked.append(function)
            return function

        class FakeTask:
            def cancel(self):
                pass

        def schedule(coroutine):
            scheduled.append(coroutine)
            return FakeTask()

        forwarder = EventForwarder(
            source="homeassistant", target_url="http://8018fb31-event-relay:8766/webhooks/homeassistant",
            secret=b"k" * 32, rules=parse_rules("relay_test: value"), sender=Mock(),
            executor=Mock(), create_task=schedule,
        )
        coroutine = forwarder.async_start(bus, mark_threadsafe)
        with self.assertRaises(StopIteration):
            coroutine.send(None)
        self.assertEqual(len(marked), 1)
        self.assertIsNone(getattr(marked[0], "__self__", None))
        self.assertEqual(bus.listeners, [("relay_test", marked[0])])
        self.assertEqual(len(scheduled), 1)
        scheduled[0].close()

    def test_listener_setup_failure_rolls_back_registered_callbacks(self):
        class Bus:
            def __init__(self):
                self.calls = 0
                self.removed = []

            def async_listen(self, _event_type, _callback):
                self.calls += 1
                if self.calls == 2:
                    raise RuntimeError("synthetic registration failure")
                return lambda: self.removed.append("removed")

        bus = Bus()
        forwarder = EventForwarder(
            source="homeassistant", target_url="http://8018fb31-event-relay:8766/webhooks/homeassistant",
            secret=b"k" * 32, rules=parse_rules("relay_test: value\nother_event: value"), sender=Mock(),
            executor=Mock(), create_task=Mock(),
        )
        startup = forwarder.async_start(bus, lambda function: function)
        with self.assertRaisesRegex(RuntimeError, "registration failure"):
            startup.send(None)
        self.assertEqual(bus.removed, ["removed"])
        self.assertEqual(forwarder._unsubscribers, [])
        self.assertIsNone(forwarder._worker)

    def test_queue_is_bounded_and_nonmatching_types_are_ignored(self):
        forwarder = EventForwarder(
            source="homeassistant", target_url="http://8018fb31-event-relay:8766/webhooks/homeassistant",
            secret=b"k" * 32, rules=parse_rules("relay_test: value"), sender=Mock(),
            executor=Mock(), create_task=Mock(), capacity=1,
        )
        when = datetime(2026, 12, 18, tzinfo=timezone.utc)
        forwarder.capture_event(SimpleNamespace(event_type="other", data={}, time_fired=when,
                                                context=SimpleNamespace(id="ctx")))
        self.assertEqual(forwarder._queue.qsize(), 0)
        forwarder.capture_event(SimpleNamespace(event_type="relay_test", data={"value": 1},
                                                time_fired=when, context=SimpleNamespace(id="one")))
        forwarder.capture_event(SimpleNamespace(event_type="relay_test", data={"value": 2},
                                                time_fired=when, context=SimpleNamespace(id="two")))
        self.assertEqual(forwarder._queue.qsize(), 1)

    def test_one_filtered_ha_event_reaches_scoped_relay_once(self):
        key = b"k" * 32
        bearer = ScopedBearer([{"owner": "owner-a", "token": "b" * 32,
                                "sources": ["homeassistant"], "events": ["relay.source.v1"]}])
        callback_url = "https://subscriber.example.invalid/events"
        callback_events = []

        def callback(url, body, headers):
            packet = json.loads(body)
            if packet.get("type") == "verification":
                return 200, json.dumps({"challenge": packet["challenge"]}).encode()
            callback_events.append(packet)
            return 204, b""

        endpoint = EventEndpoint(":memory:", oauth=bearer, approved_url=callback_url,
                                 callback_transport=callback)
        self.addCleanup(endpoint.db.close)
        principal = bearer.authenticate(["Bearer " + "b" * 32])
        endpoint.dispatch("events/subscribe", {
            "name": "relay.source.v1", "arguments": {"source": "homeassistant"},
            "delivery": {"mode": "webhook", "url": callback_url,
                         "secret": "whsec_" + base64.b64encode(b"c" * 32).decode()},
        }, principal, authenticated=True)
        registry = SourceRegistry()
        self.addCleanup(registry.close)
        adapter = WebhookSource(key, {"ha.event"})
        registry.register("owner-a", "homeassistant", adapter)
        handler = handler_for(endpoint, {"homeassistant": (registry, adapter, "owner-a")})
        statuses = []

        def signed_sender(target, body, secret, identity):
            timestamp = str(int(time.time()))
            headers = sign_request(body, secret, identity, timestamp)
            request = (b"POST /webhooks/homeassistant HTTP/1.1\r\nHost: local\r\n"
                       + b"".join((name + ": " + value + "\r\n").encode("ascii")
                                for name, value in headers.items())
                       + b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
            instance = handler.__new__(handler)
            instance.rfile = BytesIO(request)
            instance.wfile = BytesIO()
            instance.client_address = ("127.0.0.1", 0)
            instance.handle_one_request()
            status = int(instance.wfile.getvalue().split()[1])
            statuses.append(status)
            if not 200 <= status < 300:
                raise OSError("synthetic Relay rejected event")

        async def executor(function, *args):
            return function(*args)

        forwarder = EventForwarder(
            source="homeassistant", target_url="http://8018fb31-event-relay:8766/webhooks/homeassistant",
            secret=key, rules=parse_rules("state_changed: entity_id,new_state.state"),
            sender=signed_sender, executor=executor, create_task=lambda *_args: None,
        )
        event = SimpleNamespace(
            event_type="state_changed",
            time_fired=datetime(2026, 12, 18, tzinfo=timezone.utc),
            context=SimpleNamespace(id="fixture-context"),
            data={"entity_id": "sensor.test", "new_state": {"state": "ready", "attributes": {"api_key": "hidden"}},
                  "prompt": "unselected content", "access_token": "hidden"},
        )
        forwarder.capture_event(event)
        forwarder.capture_event(event)
        self.assertEqual(forwarder._queue.qsize(), 1)
        identity, body = forwarder._queue.get_nowait()
        signed_sender(forwarder.target_url, body, forwarder.secret, identity)
        self.assertEqual(statuses, [202])
        self.assertEqual(len(callback_events), 1)
        delivered = callback_events[0]["data"]["producer"]["payload"]
        self.assertEqual(delivered, {
            "event_type": "state_changed",
            "data": {"entity_id": "sensor.test", "new_state": {"state": "ready"}},
        })
        self.assertNotIn("access_token", body.decode())
        forwarder.capture_event(event)
        self.assertEqual(forwarder._queue.qsize(), 0)
        other = SimpleNamespace(event_type="other_event", data={}, time_fired=event.time_fired,
                                context=event.context)
        forwarder.capture_event(other)
        self.assertEqual(forwarder._queue.qsize(), 0)

        unsubscribe = endpoint.dispatch("events/unsubscribe", {
            "name": "relay.source.v1", "arguments": {"source": "homeassistant"},
            "delivery": {"mode": "webhook", "url": callback_url},
        }, principal, authenticated=True)
        self.assertEqual(unsubscribe, {})
        later = SimpleNamespace(
            event_type="state_changed",
            time_fired=datetime(2026, 12, 18, 0, 0, 1, tzinfo=timezone.utc),
            context=SimpleNamespace(id="later-fixture-context"),
            data={"entity_id": "sensor.test", "new_state": {"state": "off"}},
        )
        forwarder.capture_event(later)
        identity, body = forwarder._queue.get_nowait()
        signed_sender(forwarder.target_url, body, forwarder.secret, identity)
        self.assertEqual(statuses, [202, 202])
        self.assertEqual(len(callback_events), 1)


if __name__ == "__main__":
    unittest.main()
