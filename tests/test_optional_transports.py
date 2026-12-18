from collections import deque
import json
import ssl
from threading import Thread
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from event_relay.core import Rejected
from event_relay.sources import Feed
from event_relay.transport_ha import SUPERVISOR_HA_WS, open_ha_subscription
from event_relay.transport_mqtt import open_mqtt_subscription


class FakePaho:
    def __init__(self, *, suback=1, silent=False, connect_reason=0):
        self._callbacks = deque()
        self.actions = []
        self.suback = suback
        self.silent = silent
        self.connect_reason = connect_reason

    def tls_set_context(self, context):
        self.tls = context

    def username_pw_set(self, username, password):
        self.credentials = username, password

    def connect(self, host, port, **kwargs):
        self.actions.append(("connect", host, port, kwargs))
        def connack():
            reason = SimpleNamespace(is_failure=self.connect_reason != 0, value=self.connect_reason)
            self.on_connect(self, None, None, reason, None)
            return 2 if reason.is_failure else 0

        self._callbacks.append(connack)
        return 0

    def subscribe(self, topics):
        self.actions.append(("subscribe", topics))
        if not self.silent:
            self._callbacks.append(lambda: self.on_subscribe(self, None, 7,
                                   [SimpleNamespace(value=self.suback)], None))
        return 0, 7

    def message(self, *, number=11, retained=False):
        body = b'{"id":"fixture","timestamp":"2026-12-13T21:00:00Z","payload":{"state":"on"}}'
        self._callbacks.append(lambda: self.on_message(self, None, SimpleNamespace(
            topic="fixture/state", payload=body, retain=retained, qos=1, mid=number)))

    def ack(self, mid, qos):
        self.actions.append(("ack", mid, qos))
        return 0

    def unsubscribe(self, topics):
        self.actions.append(("unsubscribe", topics))
        self._callbacks.append(lambda: self.on_unsubscribe(
            self, None, 8, [SimpleNamespace(is_failure=False)], None))
        return 0, 8

    def loop(self, timeout):
        assert 0 <= timeout <= 1
        if self._callbacks:
            return self._callbacks.popleft()() or 0
        else:
            # The fake clock in the timeout test controls the deadline.
            pass
        return 0

    def disconnect(self):
        self.actions.append(("disconnect",))

    def socket(self):
        return None


def mqtt_module(client, options):
    def construct(*args, **kwargs):
        options.update(kwargs)
        return client

    return SimpleNamespace(Client=construct, CallbackAPIVersion=SimpleNamespace(VERSION2=2),
                           MQTTv5=5, Properties=lambda _: SimpleNamespace(),
                           PacketTypes=SimpleNamespace(CONNECT=1), MQTT_ERR_SUCCESS=0)


def mqtt_fixture(client, options):
    return open_mqtt_subscription("mqtt.example.invalid", 8883, ("fixture/state",),
                                  client_id="fixture", username="fake-user", password="fake-password",
                                  mqtt=mqtt_module(client, options))


class OptionalTransportTests(unittest.TestCase):
    def test_mqtt_incoming_message_log_excludes_payload(self):
        client, options = FakePaho(), {}
        subscription = mqtt_fixture(client, options)
        client.message()
        with self.assertLogs("relay", level="DEBUG") as output:
            message = json.loads(subscription.read())
        self.assertEqual(message["topic"], "fixture/state")
        logs = "\n".join(output.output)
        self.assertIn("[MQTT] incoming message topic=fixture/state bytes=", logs)
        self.assertNotIn('"state":"on"', logs)
        subscription.acknowledge()
        subscription.close()

    def test_retained_mqtt_message_is_logged_as_filtered_not_delivered(self):
        client, options = FakePaho(), {}
        subscription = mqtt_fixture(client, options)
        client.message(retained=True)
        with self.assertLogs("relay", level="DEBUG") as output:
            self.assertIsNone(subscription.read())
        logs = "\n".join(output.output)
        self.assertIn("queued=True", logs)
        self.assertIn("[MQTT] message filtered topic=fixture/state reason=retained", logs)
        self.assertNotIn('"state":"on"', logs)
        subscription.close()

    def test_ha_maps_tls_bounds_and_single_thread_use(self):
        messages = deque([{"type": "auth_required"}, {"type": "auth_ok"},
                          {"id": 1, "type": "result", "success": True},
                          {"id": 2, "type": "result", "success": True}])
        options = {}

        class FakeConnection:
            def recv(self, timeout):
                self.assert_timeout = timeout
                return json.dumps(messages.popleft())

            def send(self, raw):
                pass

            def close(self):
                options["closed"] = True

        def fake_connect(uri, **kwargs):
            options.update(kwargs)
            self.assertEqual(uri, "wss://ha.example.invalid/api/websocket")
            return FakeConnection()

        with self.assertRaises(ValueError):
            open_ha_subscription("ws://ha.example.invalid/api/websocket", "fake", connect=fake_connect)
        subscription = open_ha_subscription("wss://ha.example.invalid/api/websocket",
                                            "fake", connect=fake_connect)
        self.assertIsNone(options["proxy"])
        self.assertEqual((options["open_timeout"], options["close_timeout"], options["max_size"]),
                         (2, 1, 2048))
        self.assertTrue(options["ssl"].check_hostname)
        self.assertEqual(options["ssl"].verify_mode, ssl.CERT_REQUIRED)
        errors = []

        def foreign_call():
            try:
                subscription.read()
            except RuntimeError as err:
                errors.append(err)

        worker = Thread(target=foreign_call)
        worker.start()
        worker.join(timeout=1)
        self.assertEqual(len(errors), 1)
        subscription.close()
        self.assertTrue(options["closed"])

    def test_ha_supervisor_default_uses_internal_address_without_proxy(self):
        class FakeConnection:
            def __init__(self):
                self.messages = iter([{"type": "auth_required"}, {"type": "auth_ok"},
                                      {"id": 1, "type": "result", "success": True},
                                      {"id": 2, "type": "result", "success": True}])

            def recv(self, timeout):
                return json.dumps(next(self.messages))

            def send(self, raw):
                pass

            def close(self):
                pass

        def connect(uri, **options):
            self.assertEqual(uri, "ws://homeassistant:8123/api/websocket")
            self.assertNotIn("ssl", options)
            self.assertIsNone(options["proxy"])
            return FakeConnection()

        subscription = open_ha_subscription(SUPERVISOR_HA_WS, "synthetic", connect=connect)
        subscription.close()

    def test_mqtt_ack_follows_local_acceptance_and_close_waits_for_unsuback(self):
        client, options = FakePaho(), {}
        subscription = mqtt_fixture(client, options)
        self.assertTrue(options["manual_ack"])
        self.assertFalse(options["reconnect_on_failure"])
        self.assertTrue(client.tls.check_hostname)
        self.assertEqual(client.tls.verify_mode, ssl.CERT_REQUIRED)
        properties = client.actions[0][3]["properties"]
        self.assertEqual((properties.MaximumPacketSize, properties.ReceiveMaximum), (2304, 8))
        client.message()
        feed = Feed(lambda: subscription)

        def accept(raw):
            self.assertEqual(json.loads(raw)["topic"], "fixture/state")
            self.assertNotIn(("ack", 11, 1), client.actions)

        feed.step(0, accept)
        self.assertIn(("ack", 11, 1), client.actions)
        feed.close()
        self.assertEqual(client.actions[-2:], [("unsubscribe", ["fixture/state"]), ("disconnect",)])

    def test_rejected_suback_and_sink_failure_close_without_ack(self):
        auth_denied = FakePaho(connect_reason=0x87)
        with self.assertRaises(Rejected) as denied:
            mqtt_fixture(auth_denied, {})
        self.assertEqual(denied.exception.status, 401)
        self.assertEqual(auth_denied.actions[-1], ("disconnect",))
        refused = FakePaho(suback=128)
        with self.assertRaises(Rejected):
            mqtt_fixture(refused, {})
        self.assertEqual(refused.actions[-1], ("disconnect",))
        silent = FakePaho(silent=True)
        with patch("event_relay.transport_mqtt.time.monotonic", side_effect=[0, 0, 0, 2]):
            with self.assertRaises(TimeoutError):
                mqtt_fixture(silent, {})
        self.assertEqual(silent.actions[-1], ("disconnect",))
        client = FakePaho()
        subscription = mqtt_fixture(client, {})
        feed = Feed(lambda: subscription)
        client.message(number=12)

        def fail(_raw):
            raise OSError("fixture sink unavailable")

        with self.assertRaises(OSError):
            feed.step(0, fail)
        self.assertNotIn(("ack", 12, 1), client.actions)
        self.assertEqual(client.actions[-2:], [("unsubscribe", ["fixture/state"]), ("disconnect",)])

        client = FakePaho()
        subscription = mqtt_fixture(client, {})
        subscription.acknowledge = lambda: (_ for _ in ()).throw(OSError("ack failed"))
        feed = Feed(lambda: subscription)
        client.message(number=13)
        with self.assertRaises(OSError):
            feed.step(0, lambda _raw: None)
        self.assertEqual(client.actions[-2:], [("unsubscribe", ["fixture/state"]), ("disconnect",)])
