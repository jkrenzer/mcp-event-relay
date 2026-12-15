import unittest
from unittest.mock import Mock

from event_relay.callback_policy import CallbackPolicy


class CallbackPolicyTests(unittest.TestCase):
    def test_exact_url_and_resolution_are_checked_before_dial(self):
        url = "https://callback.example.invalid/events"
        resolve = Mock(side_effect=[["93.184.215.14"], ["93.184.215.14", "127.0.0.1"]])
        send = Mock(return_value=(204, b""))
        callback = CallbackPolicy(url, resolve=resolve, send=send)
        with self.assertRaises(OSError):
            callback(url + "/other", b"{}", {})
        resolve.assert_not_called()
        self.assertEqual(callback(url, b"{}", {}), (204, b""))
        self.assertEqual(send.call_args.args,
                         ("callback.example.invalid", "93.184.215.14", "/events", b"{}", {}))
        self.assertEqual(send.call_args.kwargs["deadline"], resolve.call_args.kwargs["deadline"])
        self.assertEqual(send.call_args.kwargs["max_response"], 2048)
        with self.assertRaises(OSError):
            callback(url, b"{}", {})
        send.assert_called_once()

    def test_redirect_oversized_response_and_insecure_url_fail(self):
        url = "https://callback.example.invalid/events"
        resolve = Mock(return_value=["93.184.215.14"])
        send = Mock(side_effect=[(302, b""), (200, b"x" * 2049)])
        callback = CallbackPolicy(url, resolve=resolve, send=send)
        for _ in range(2):
            with self.assertRaises(OSError):
                callback(url, b"{}", {})
        self.assertEqual(send.call_count, 2)
        with self.assertRaises(ValueError):
            CallbackPolicy("http://callback.example.invalid/events", resolve=resolve, send=send)
