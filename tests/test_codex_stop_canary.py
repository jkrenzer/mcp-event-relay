import base64
import hashlib
import hmac
from io import BytesIO
import json
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "custom_components"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from codex_stop_canary import MARKER, SOURCE, build_event, send_from_hook
from event_relay.mcp_test import EventEndpoint, handler_for
from event_relay.scoped_bearer import ScopedBearer
from event_relay_forwarder.sender import sign_request
from event_relay.source_webhook import WebhookSource
from event_relay.sources import SourceRegistry


class CodexStopCanaryTests(unittest.TestCase):
    def test_only_minimal_stop_fields_become_an_event(self):
        raw = json.dumps({
            "hook_event_name": "Stop", "session_id": "session-a", "turn_id": "turn-a",
            "stop_hook_active": False, "transcript_path": "C:/private/transcript.jsonl",
            "cwd": "C:/private/project", "last_assistant_message": "private answer",
            "model": "model-name", "permission_mode": "default",
        }).encode()
        message_id, body = build_event(raw, now=1797590000)
        packet = json.loads(body)
        self.assertEqual(len(message_id), 64)
        self.assertEqual(packet["type"], "coding.agent.turn_stopped")
        self.assertEqual(packet["payload"], {
            "marker": MARKER, "session_id": "session-a", "turn_id": "turn-a",
            "outcome": "unknown",
        })
        self.assertTrue(packet["timestamp"].endswith("Z"))
        for secret_value in ("private/transcript", "private/project", "private answer", "model-name"):
            self.assertNotIn(secret_value, body.decode())
        self.assertEqual(build_event(raw, now=1797590000), (message_id, body))

    def test_wrong_hook_repeat_and_disabled_sender_never_send(self):
        sender = Mock(return_value=202)
        wrong_hook = json.dumps({"hook_event_name": "SessionEnd"}).encode()
        self.assertIsNone(send_from_hook(wrong_hook, environ={"RELAY_CODEX_STOP_CANARY_ENABLED": "1",
                                                               "RELAY_CODEX_STOP_CANARY_WEBHOOK_URL":
                                                               "https://relay.example.invalid/webhooks/radius-canary"},
                                        sender=sender))
        repeat = json.dumps({"hook_event_name": "Stop", "stop_hook_active": True,
                             "session_id": "session-a", "turn_id": "turn-a"}).encode()
        self.assertIsNone(send_from_hook(repeat, environ={"RELAY_CODEX_STOP_CANARY_ENABLED": "1",
                                                           "RELAY_CODEX_STOP_CANARY_WEBHOOK_URL":
                                                           "https://relay.example.invalid/webhooks/radius-canary"},
                                        sender=sender))
        self.assertIsNone(send_from_hook(b"ignored", environ={}, sender=sender))
        sender.assert_not_called()

    def test_bounds_and_types_fail_closed(self):
        with self.assertRaises(ValueError):
            build_event(b"{" * 8193)
        for item in (
            {"hook_event_name": "Stop", "stop_hook_active": False,
             "session_id": ["not", "text"], "turn_id": "turn-a"},
            {"hook_event_name": "Stop", "stop_hook_active": 1,
             "session_id": "session-a", "turn_id": "turn-a"},
            {"hook_event_name": "Stop", "stop_hook_active": False,
             "session_id": "session-a", "turn_id": "bad turn"},
        ):
            with self.subTest(item=item), self.assertRaises(ValueError):
                build_event(json.dumps(item).encode())
        duplicate = b'{"hook_event_name":"Stop","hook_event_name":"Stop"}'
        with self.assertRaises(ValueError):
            build_event(duplicate)

    def test_synthetic_hook_to_scoped_subscriber_once_and_unsubscribe(self):
        source_key, callback_key, bearer_token = b"s" * 32, b"c" * 32, "b" * 40
        callback_url = "https://subscriber.example.invalid/fixture"
        received, statuses = [], []

        def callback(url, body, headers):
            self.assertEqual(url, callback_url)
            signature = "v1," + base64.b64encode(hmac.digest(
                callback_key, headers["webhook-id"].encode() + b"." +
                headers["webhook-timestamp"].encode() + b"." + body, "sha256")).decode()
            self.assertTrue(hmac.compare_digest(headers["webhook-signature"], signature))
            packet = json.loads(body)
            if packet.get("type") == "verification":
                return 200, json.dumps({"challenge": packet["challenge"]}).encode()
            received.append(packet)
            return 204, b""

        access = ScopedBearer([{
            "owner": "radius-owner", "token": bearer_token,
            "sources": [SOURCE], "events": ["relay.source.v1"],
        }])
        endpoint = EventEndpoint(":memory:", oauth=access, approved_url=callback_url,
                                 callback_transport=callback)
        self.addCleanup(endpoint.db.close)
        principal = access.authenticate(["Bearer " + bearer_token])
        subscribe = {
            "name": "relay.source.v1", "arguments": {"source": SOURCE},
            "delivery": {"mode": "webhook", "url": callback_url,
                         "secret": "whsec_" + base64.b64encode(callback_key).decode()},
        }
        endpoint.dispatch("events/subscribe", subscribe, principal, authenticated=True)
        registry = SourceRegistry()
        self.addCleanup(registry.close)
        adapter = WebhookSource(source_key, {"coding.agent.turn_stopped"})
        registry.register("radius-owner", SOURCE, adapter)
        handler = handler_for(endpoint, {SOURCE: (registry, adapter, "radius-owner")})

        def memory_sender(target, body, secret, message_id):
            self.assertEqual(target, f"https://relay.example.invalid/webhooks/{SOURCE}")
            timestamp = str(int(time.time()))
            headers = sign_request(body, secret, message_id, timestamp)
            request = (f"POST /webhooks/{SOURCE} HTTP/1.1\r\nHost: relay.example.invalid\r\n".encode()
                       + b"".join((name + ": " + value + "\r\n").encode("ascii")
                                for name, value in headers.items())
                       + b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
            instance = handler.__new__(handler)
            instance.rfile, instance.wfile = BytesIO(request), BytesIO()
            instance.client_address = ("127.0.0.1", 0)
            instance.handle_one_request()
            status = int(instance.wfile.getvalue().split()[1])
            statuses.append(status)
            return status

        with tempfile.TemporaryDirectory() as temporary:
            key_file = Path(temporary) / "signing-key"
            key_file.write_bytes(source_key)
            key_file.chmod(0o600)
            config = {
                "RELAY_CODEX_STOP_CANARY_ENABLED": "1",
                "RELAY_CODEX_STOP_CANARY_WEBHOOK_URL":
                    f"https://relay.example.invalid/webhooks/{SOURCE}",
                "RELAY_CODEX_STOP_CANARY_SECRET_FILE": str(key_file),
            }
            raw = json.dumps({
                "hook_event_name": "Stop", "session_id": "session-fixture-1",
                "turn_id": "turn-fixture-1", "stop_hook_active": False,
                "transcript_path": "omit-this-path", "last_assistant_message": "omit-this-text",
            }).encode()
            self.assertEqual(send_from_hook(raw, environ=config, sender=memory_sender,
                                            clock=lambda: 1797590000), 202)
            self.assertEqual(send_from_hook(raw, environ=config, sender=memory_sender,
                                            clock=lambda: 1797590000), 200)
            self.assertEqual(statuses, [202, 200])
            self.assertEqual(len(received), 1)
            self.assertEqual(received[0]["name"], "relay.source.v1")
            self.assertEqual(received[0]["data"]["source"], SOURCE)
            self.assertEqual(received[0]["data"]["type"], "coding.agent.turn_stopped")
            self.assertEqual(received[0]["data"]["producer"]["payload"], {
                "marker": MARKER, "session_id": "session-fixture-1",
                "turn_id": "turn-fixture-1", "outcome": "unknown",
            })
            self.assertNotIn("omit-this", json.dumps(received[0]))

            endpoint.dispatch("events/unsubscribe", {
                "name": "relay.source.v1", "arguments": {"source": SOURCE},
                "delivery": {"mode": "webhook", "url": callback_url},
            }, principal, authenticated=True)
            later = json.dumps({"hook_event_name": "Stop", "session_id": "session-fixture-1",
                                "turn_id": "turn-fixture-2", "stop_hook_active": False}).encode()
            self.assertEqual(send_from_hook(later, environ=config, sender=memory_sender,
                                            clock=lambda: 1797590001), 202)
            self.assertEqual(statuses, [202, 200, 202])
            self.assertEqual(len(received), 1)


if __name__ == "__main__":
    unittest.main()
