import base64
import hashlib
import hmac
import json
from pathlib import Path
import socket
import ssl
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from manual_session_canary import (
    LABEL, MARKER, SOURCE, PrivateTarget, build_event, private_target_from_environment,
    send_manual_event, send_private_canary_event, validate_private_answers,
)
from event_relay_forwarder.sender import send_signed_event, sign_request


class ManualSessionCanaryTests(unittest.TestCase):
    def test_builds_stable_minimal_manual_event(self):
        first = build_event("session-a", "turn-a", "unknown", now=1797590000)
        self.assertEqual(first, build_event("session-a", "turn-a", "unknown", now=1797590000))
        message_id, raw = first
        packet = json.loads(raw)
        self.assertEqual(len(message_id), 64)
        self.assertEqual(packet, {
            "type": "coding.agent.turn_stopped",
            "timestamp": "2026-12-18T10:33:20Z",
            "payload": {
                "marker": MARKER, "session_id": "session-a", "turn_id": "turn-a",
                "label": LABEL, "outcome": "unknown",
            },
        })

    def test_signing_is_injected_and_uses_the_selected_source(self):
        key = b"s" * 32
        target = "https://relay.example.invalid/webhooks/radius-canary"
        calls = []

        def sender(url, body, secret, message_id):
            calls.append((url, body, secret, message_id))
            return 202

        status = send_manual_event(target, key, "session-a", "turn-a", "success",
                                   sender=sender, now=1797590000)
        self.assertEqual(status, 202)
        self.assertEqual(len(calls), 1)
        url, body, secret, message_id = calls[0]
        self.assertEqual(url, target)
        self.assertEqual(secret, key)
        expected_id = hashlib.sha256(json.dumps(
            [SOURCE, "session-a", "turn-a", MARKER], separators=(",", ":"),
        ).encode("ascii")).hexdigest()
        self.assertEqual(message_id, expected_id)
        self.assertEqual(json.loads(body)["payload"], {
            "marker": MARKER, "session_id": "session-a", "turn_id": "turn-a",
            "label": LABEL, "outcome": "success",
        })
        headers = sign_request(body, secret, message_id, "1797590000")
        expected = "v1," + base64.b64encode(hmac.digest(
            key, (message_id + ".1797590000.").encode() + body, "sha256",
        )).decode()
        self.assertEqual(headers["webhook-signature"], expected)

    def test_invalid_identity_outcome_and_http_target_fail_closed(self):
        for args in (
            ("bad id", "turn-a", "unknown"),
            ("session-a", "turn-a", "maybe"),
        ):
            with self.subTest(args=args), self.assertRaises(ValueError):
                build_event(*args)
        with self.assertRaises(ValueError):
            send_manual_event("http://192.168.1.4/webhooks/radius-canary", b"s" * 32,
                              "session-a", "turn-a", "unknown", sender=lambda *_: 202)
        with self.assertRaises(ValueError):
            send_manual_event("https://relay.example.invalid/webhooks/radius-canary", b"short",
                              "session-a", "turn-a", "unknown", sender=lambda *_: 202)

    def test_private_target_is_opt_in_and_bound_to_one_exact_host_path_and_address_set(self):
        self.assertIsNone(private_target_from_environment({}))
        with self.assertRaisesRegex(ValueError, "switch"):
            private_target_from_environment({"RELAY_CANARY_ALLOW_PRIVATE_TARGET": "yes"})
        with self.assertRaisesRegex(ValueError, "requires"):
            private_target_from_environment({"RELAY_CANARY_ALLOW_PRIVATE_TARGET": "1"})
        policy = private_target_from_environment({
            "RELAY_CANARY_ALLOW_PRIVATE_TARGET": "1",
            "RELAY_CANARY_PRIVATE_HOST": "relay-test.example.invalid",
            "RELAY_CANARY_PRIVATE_ADDRESSES": "192.168.10.5,fd12:3456::5",
        })
        self.assertEqual(policy, PrivateTarget(
            "relay-test.example.invalid", frozenset({"192.168.10.5", "fd12:3456::5"})))
        calls = []

        def sender(url, body, secret, message_id):
            calls.append(url)
            return 202

        valid = "https://relay-test.example.invalid/webhooks/radius-canary"
        self.assertEqual(send_manual_event(valid, b"s" * 32, "session-a", "turn-a", "unknown",
                                           sender=sender, private_target=policy), 202)
        self.assertEqual(calls, [valid])
        for target in (
            "https://other.example.invalid/webhooks/radius-canary",
            "https://relay-test.example.invalid/webhooks/other",
            "https://relay-test.example.invalid:444/webhooks/radius-canary",
            "https://192.168.10.5/webhooks/radius-canary",
        ):
            with self.subTest(target=target), self.assertRaises(ValueError):
                send_manual_event(target, b"s" * 32, "session-a", "turn-a", "unknown",
                                  sender=sender, private_target=policy)
        self.assertEqual(calls, [valid])
        with self.assertRaises(ValueError):
            private_target_from_environment({
                "RELAY_CANARY_ALLOW_PRIVATE_TARGET": "1",
                "RELAY_CANARY_PRIVATE_HOST": "relay-test.example.invalid",
                "RELAY_CANARY_PRIVATE_ADDRESSES": "192.168.10.0/24",
            })
        for addresses in ({"192.168.10.5"}, frozenset({"8.8.8.8"}),
                          frozenset({"192.168.10.0/24"})):
            with self.subTest(addresses=addresses), self.assertRaises(ValueError):
                PrivateTarget("relay-test.example.invalid", addresses)

    def test_private_dns_answers_must_all_match_the_exact_unicast_allowlist(self):
        policy = frozenset({"192.168.10.5", "fd12:3456::5"})
        v4 = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("192.168.10.5", 443))
        v6 = (socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("fd12:3456::5", 443, 0, 0))
        self.assertEqual(validate_private_answers([v6, v4], policy), [
            (socket.AF_INET, "192.168.10.5"), (socket.AF_INET6, "fd12:3456::5")])
        for rows in (
            [v4, (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("192.168.10.6", 443))],
            [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("8.8.8.8", 443))],
            [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", 443))],
            [(socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("::ffff:192.168.10.5", 443, 0, 0))],
        ):
            with self.subTest(rows=rows), self.assertRaises(OSError):
                validate_private_answers(rows, policy)

    def test_opt_out_uses_existing_public_policy_and_rejects_private_dns(self):
        url = "https://relay-test.example.invalid/webhooks/radius-canary"
        answer = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("192.168.10.5", 443))

        def strict_sender(target, body, secret, message_id):
            return send_signed_event(target, body, secret, message_id,
                                     resolver=lambda *_args, **_kwargs: [answer])

        with self.assertRaisesRegex(OSError, "not public"):
            send_manual_event(url, b"s" * 32, "session-a", "turn-a", "unknown",
                              sender=strict_sender)

    def test_private_sender_pins_allowed_peer_and_uses_verified_hostname_tls(self):
        policy = PrivateTarget("relay-test.example.invalid", frozenset({"192.168.10.5"}))
        url = "https://relay-test.example.invalid/webhooks/radius-canary"
        answer = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("192.168.10.5", 443))

        class FakeSocket:
            def __init__(self):
                self.connected = None
                self.closed = False
                self.timeout = None

            def settimeout(self, value):
                self.timeout = value

            def connect(self, address):
                self.connected = address

            def dup(self):
                return Mock()

            def close(self):
                self.closed = True

        class FakeTlsSocket(FakeSocket):
            pass

        class FakeContext:
            verify_mode = ssl.CERT_REQUIRED
            check_hostname = True

            def __init__(self):
                self.hostname = None
                self.tls_socket = FakeTlsSocket()

            def wrap_socket(self, _raw, *, server_hostname):
                self.hostname = server_hostname
                return self.tls_socket

        class FakeResponse:
            def __init__(self, status, length):
                self.status, self.length = status, length

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def read(self, _limit):
                return b""

        class FakeConnection:
            def __init__(self, host, port, *, timeout, context, response):
                self.host, self.port, self.context = host, port, context
                self.response = response
                self.request_args = None
                self.request_count = 0
                self.closed = False

            def request(self, method, path, *, body, headers):
                self.request_count += 1
                self.request_args = (method, path, body, headers)

            def getresponse(self):
                return self.response

            def close(self):
                self.closed = True

        for response_status, response_length, error in (
            (202, 0, None), (302, 0, "redirect refused"), (202, 2049, "size limit"),
        ):
            with self.subTest(status=response_status, length=response_length):
                raw = FakeSocket()
                context = FakeContext()
                connection = FakeConnection(
                    policy.hostname, 443, timeout=1, context=context,
                    response=FakeResponse(response_status, response_length),
                )
                with patch("manual_session_canary.socket.socket", return_value=raw), \
                     patch("manual_session_canary.ssl.create_default_context", return_value=context), \
                     patch("manual_session_canary.HTTPSConnection", return_value=connection):
                    if error:
                        with self.assertRaisesRegex(OSError, error):
                            send_private_canary_event(
                                url, b"{}", b"s" * 32, "a" * 64, policy,
                                resolver=lambda *_args, **_kwargs: [answer], clock=lambda: 12345,
                            )
                    else:
                        status = send_private_canary_event(
                            url, b"{}", b"s" * 32, "a" * 64, policy,
                            resolver=lambda *_args, **_kwargs: [answer], clock=lambda: 12345,
                        )
                if not error:
                    self.assertEqual(status, 202)
                self.assertEqual(connection.request_count, 1)
                self.assertEqual(raw.connected, ("192.168.10.5", 443))
                self.assertEqual(context.hostname, policy.hostname)
                self.assertEqual(connection.request_args[:2], ("POST", "/webhooks/radius-canary"))
                self.assertTrue(connection.closed)

    def test_private_sender_rejects_unlisted_dns_before_opening_a_socket(self):
        policy = PrivateTarget("relay-test.example.invalid", frozenset({"192.168.10.5"}))
        answer = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("192.168.10.6", 443))
        socket_factory = Mock()
        with patch("manual_session_canary.socket.socket", socket_factory):
            with self.assertRaisesRegex(OSError, "outside the private canary allowlist"):
                send_private_canary_event(
                    "https://relay-test.example.invalid/webhooks/radius-canary",
                    b"{}", b"s" * 32, "a" * 64, policy,
                    resolver=lambda *_args, **_kwargs: [answer],
                )
        socket_factory.assert_not_called()


if __name__ == "__main__":
    unittest.main()
