import unittest
from unittest.mock import Mock

from event_relay.callback_policy import CallbackFailure, CallbackPolicy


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

    def test_success_status_with_invalid_response_shape_is_not_reported_as_http_status(self):
        policy = CallbackPolicy("https://callback.example.invalid/events",
                                resolve=lambda *_args, **_kwargs: ["93.184.215.14"],
                                send=lambda *_args, **_kwargs: (200, "not-bytes"))
        with self.assertRaises(CallbackFailure) as failure:
            policy("https://callback.example.invalid/events", b"{}", {})
        self.assertEqual(failure.exception.reason, "callback_response_invalid")

    def test_multiple_exact_and_path_wildcard_callback_allowlist(self):
        resolve = Mock(return_value=["93.184.215.14"])
        send = Mock(return_value=(204, b""))
        policy = CallbackPolicy(approved_urls=[
            "https://one.example.invalid/events",
            "https://two.example.invalid/mcp/*",
        ], resolve=resolve, send=send)
        self.assertTrue(policy.is_allowed("https://one.example.invalid/events"))
        exact_query = "https://one.example.invalid/events?key=synthetic"
        with_query = CallbackPolicy(approved_urls=[exact_query], resolve=resolve, send=send)
        self.assertTrue(with_query.is_allowed(exact_query))
        self.assertFalse(with_query.is_allowed("https://one.example.invalid/events?key=other"))
        self.assertTrue(policy.is_allowed("https://two.example.invalid/mcp/a/b"))
        self.assertTrue(policy.is_allowed("https://two.example.invalid/mcp/a?key=synthetic"))
        self.assertFalse(policy.is_allowed("https://two.example.invalid/mcp/"))
        self.assertFalse(policy.is_allowed("https://two.example.invalid/other"))
        self.assertFalse(policy.is_allowed("https://other.example.invalid/mcp/a"))
        self.assertEqual(policy("https://two.example.invalid/mcp/a", b"{}", {})[0], 204)
        for url in ("http://two.example.invalid/mcp/a", "https://two.example.invalid:444/mcp/a",
                    "https://two.example.invalid.evil/mcp/a"):
            with self.subTest(url=url), self.assertRaises(OSError):
                policy(url, b"{}", {})
        self.assertEqual(resolve.call_count, 1)
        with self.assertRaises(ValueError):
            CallbackPolicy(approved_urls=["https://*.example.invalid/*"], resolve=resolve, send=send)
        with self.assertRaises(ValueError):
            CallbackPolicy(approved_urls=["https://two.example.invalid/mcp/*/more"], resolve=resolve, send=send)
        with self.assertRaises(ValueError):
            CallbackPolicy("https://one.example.invalid/events", approved_urls=[
                "https://one.example.invalid/events",], resolve=resolve, send=send)
        with self.assertRaises(ValueError):
            CallbackPolicy("https://one.example.invalid/events", approved_urls=[
                f"https://two.example.invalid/{index}" for index in range(16)], resolve=resolve, send=send)

    def test_wildcard_rejects_noncanonical_paths_before_dns(self):
        resolve = Mock(return_value=["93.184.215.14"])
        send = Mock(return_value=(204, b""))
        policy = CallbackPolicy(approved_urls=["https://events.example.invalid/mcp/*"],
                                resolve=resolve, send=send)
        for path in ("/mcp/../admin", "/mcp/%2e%2e/admin", "/mcp/%2fadmin",
                     "/mcp//admin", "/mcp/./admin", "/mcp\\admin"):
            url = "https://events.example.invalid" + path
            with self.subTest(path=path):
                self.assertFalse(policy.is_allowed(url))
                with self.assertRaises(OSError):
                    policy(url, b"{}", {})
        resolve.assert_not_called()
        send.assert_not_called()
