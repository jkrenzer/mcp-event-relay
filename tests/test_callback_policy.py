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

    def test_public_dual_stack_prefers_ipv4_and_ipv6_only_is_allowed(self):
        ipv4 = "93.184.215.14"
        ipv6 = "2606:4700:4700::1111"
        send = Mock(return_value=(204, b""))
        resolve = Mock(return_value=[ipv6, ipv4])
        callback = CallbackPolicy("https://callback.example.invalid/events",
                                  resolve=resolve, send=send)
        callback("https://callback.example.invalid/events", b"{}", {})
        self.assertEqual(send.call_args.args[1], ipv4)

        resolve.return_value = [ipv6]
        callback("https://callback.example.invalid/events", b"{}", {})
        self.assertEqual(send.call_args.args[1], ipv6)

    def test_any_non_global_answer_rejects_the_whole_dual_stack_set(self):
        send = Mock(return_value=(204, b""))
        callback = CallbackPolicy(
            "https://callback.example.invalid/events",
            resolve=lambda *_args, **_kwargs: ["93.184.215.14", "fd00::1"],
            send=send,
        )
        with self.assertRaises(CallbackFailure) as failure:
            callback("https://callback.example.invalid/events", b"{}", {})
        self.assertEqual(failure.exception.reason, "dns_local_address_rejected")
        send.assert_not_called()

    def test_private_callback_answers_are_rejected_and_warn(self):
        url = "https://callback.example.invalid/events"
        for private_answer in ("192.168.10.8", "fd12:3456:789a::8"):
            send = Mock()
            denied = CallbackPolicy(url, resolve=lambda *_a, **_k: [private_answer], send=send)
            with self.subTest(address=private_answer), self.assertLogs("relay", level="WARNING") as warning:
                with self.assertRaises(CallbackFailure) as failure:
                    denied(url, b"{}", {})
            self.assertEqual(failure.exception.reason, "dns_local_address_rejected")
            self.assertIn("reason=local_address_not_allowed", "\n".join(warning.output))
            send.assert_not_called()

    def test_nonpublic_special_and_scoped_answers_are_rejected(self):
        url = "https://callback.example.invalid/events"
        for address in ("127.0.0.1", "169.254.1.1", "fe80::1", "::1", "224.0.0.1",
                        "ff0e::1", "::ffff:8.8.8.8", "64:ff9b::808:808",
                        "2001:4860:4860::8888%eth0", "2001:1::1", "2001:db8::1",
                        "2002::1", "3fff::1", "100.64.0.1", "192.0.0.9",
                        "192.0.2.1", "192.88.99.1", "198.18.0.1", "198.51.100.1",
                        "203.0.113.1", "240.0.0.1"):
            with self.subTest(address=address):
                policy = CallbackPolicy(
                    url, resolve=lambda *_a, address=address, **_k: [address], send=Mock(),
                )
                with self.assertLogs("relay", level="WARNING") as warning:
                    with self.assertRaises(CallbackFailure) as failure:
                        policy(url, b"{}", {})
                self.assertEqual(failure.exception.reason, "dns_non_global_address_rejected")
                self.assertIn("reason=non_public_address_rejected", "\n".join(warning.output))

    def test_debug_dns_answer_counts_do_not_expose_addresses_or_hostnames(self):
        url = "https://callback.example.invalid/events"
        policy = CallbackPolicy(
            url, resolve=lambda *_a, **_k: ["192.168.10.8", "93.184.215.14"],
            send=Mock(),
        )
        with self.assertLogs("relay", level="DEBUG") as output:
            with self.assertRaises(CallbackFailure):
                policy(url, b"{}", {})
        logs = "\n".join(output.output)
        self.assertIn("ipv4=2 ipv6=0 public=1 local=1 blocked=0", logs)
        self.assertNotIn("192.168.10.8", logs)
        self.assertNotIn("93.184.215.14", logs)
        self.assertNotIn("callback.example.invalid", logs)

    def test_invalid_resolver_text_has_a_distinct_redacted_reason(self):
        for answer in ("not-an-address", 123, True, "x" * 46):
            callback = CallbackPolicy(
                "https://callback.example.invalid/events",
                resolve=lambda *_args, answer=answer, **_kwargs: [answer],
                send=Mock(),
            )
            with self.subTest(answer_type=type(answer).__name__), self.assertRaises(CallbackFailure) as failure:
                callback("https://callback.example.invalid/events", b"{}", {})
            self.assertEqual(failure.exception.reason, "dns_address_invalid")
