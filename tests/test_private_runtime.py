import ssl
from time import monotonic
import unittest
from unittest.mock import MagicMock, patch

from event_relay.callback_policy import CallbackFailure
from event_relay.private_runtime import private_runtime, send_https


class PrivateRuntimeTests(unittest.TestCase):
    def test_binds_only_loopback(self):
        with patch("event_relay.private_runtime.HTTPServer") as server_type:
            with private_runtime(":memory:", b"a" * 32, b"p" * 32):
                self.assertEqual(server_type.call_args.args[0], ("127.0.0.1", 0))

    def test_sender_dials_numeric_peer_and_verifies_original_hostname(self):
        response = MagicMock(status=204, length=0)
        response.__enter__.return_value = response
        response.read.return_value = b""
        context = MagicMock(wraps=ssl.create_default_context())
        raw = MagicMock()
        raw.__enter__.return_value = raw
        with (patch("event_relay.private_runtime.ssl.create_default_context", return_value=context),
              patch("event_relay.private_runtime.socket.socket", return_value=raw),
              patch("event_relay.private_runtime.HTTPSConnection") as factory):
            connection = factory.return_value
            connection.getresponse.return_value = response
            context.wrap_socket.return_value = MagicMock()
            deadline = monotonic() + 2
            args = ("callback.example.invalid", "93.184.215.14", "/events", b"{}", {})
            self.assertEqual(send_https(*args, deadline=deadline, max_response=16), (204, b""))
            raw.connect.assert_called_once_with(("93.184.215.14", 443))
            context.wrap_socket.assert_called_once_with(raw, server_hostname=args[0])
            self.assertTrue(context._mock_wraps.check_hostname)
            self.assertEqual(context._mock_wraps.verify_mode, ssl.CERT_REQUIRED)
            response.read.assert_called_once_with(17)
            response.status = 302
            with self.assertRaises(OSError):
                send_https(*args, deadline=deadline, max_response=16)
            response.status, response.length = 200, None
            response.read.return_value = b"x" * 17
            with self.assertRaises(OSError):
                send_https(*args, deadline=deadline, max_response=16)
            with self.assertRaises(TimeoutError):
                send_https(*args, deadline=monotonic() - 1, max_response=16)
            self.assertEqual(raw.connect.call_count, 3)

    def test_sender_does_not_send_http_when_certificate_rejected(self):
        with (patch("event_relay.private_runtime.ssl.create_default_context") as context,
              patch("event_relay.private_runtime.socket.socket"),
              patch("event_relay.private_runtime.HTTPSConnection") as factory):
            context.return_value.wrap_socket.side_effect = ssl.SSLCertVerificationError()
            with self.assertRaises(CallbackFailure) as failure:
                send_https("callback.example.invalid", "93.184.215.14", "/", b"{}", {},
                           deadline=monotonic() + 2, max_response=16)
            self.assertEqual(failure.exception.reason, "tls_verification_failed")
            factory.assert_not_called()

    def test_sender_preserves_tcp_connect_timeout_category(self):
        raw = MagicMock()
        raw.__enter__.return_value = raw
        raw.connect.side_effect = TimeoutError()
        with patch("event_relay.private_runtime.socket.socket", return_value=raw):
            with self.assertRaises(CallbackFailure) as failure:
                send_https("callback.example.invalid", "93.184.215.14", "/", b"{}", {},
                           deadline=monotonic() + 2, max_response=16)
        self.assertEqual(failure.exception.reason, "connect_timeout")
