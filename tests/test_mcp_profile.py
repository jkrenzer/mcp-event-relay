import base64
import hmac
from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from event_relay.completion import submit_completion
from event_relay.core import Rejected, Relay
from event_relay.mcp_test import EventEndpoint, _callback_allowlist_hint, handler_for


class MCPProfileTests(unittest.TestCase):
    def test_callback_hint_validates_host_and_only_suggests_known_openai_prefix(self):
        expected = ("https://connectors.api.openai.com",
                    "https://connectors.api.openai.com/webhook/mcp-events/*")
        self.assertEqual(_callback_allowlist_hint(
            "https://connectors.api.openai.com/webhook/mcp-events/synthetic-id?query=private"), expected)
        for unsafe in (
            "https://attacker.example.invalid/webhook/mcp-events/synthetic-id",
            "https://user@connectors.api.openai.com/webhook/mcp-events/synthetic-id",
            "https://connectors.api.openai.com:444/webhook/mcp-events/synthetic-id",
            "https://bad\nhost.example.invalid/webhook/mcp-events/synthetic-id",
        ):
            origin, candidate = _callback_allowlist_hint(unsafe)
            self.assertNotEqual(candidate, expected[1])
            self.assertNotIn("\n", origin)

    def test_openai_request_metadata_is_ignored_and_only_agent_hint_is_logged(self):
        endpoint = EventEndpoint(":memory:", b"a" * 32)
        self.addCleanup(endpoint.db.close)
        metadata = {"openai/userAgent": "ChatGPT/1.2\nInjected: value",
                    "openai/locale": "en-US", "openai/userLocation": {"city": "private-city"},
                    "openai/subject": "private-subject", "openai/session": "private-session"}
        with self.assertLogs("relay", level="DEBUG") as output:
            result = endpoint.dispatch("tools/call", {"name": "relay_status", "arguments": {},
                                         "_meta": metadata}, authenticated=True)
        self.assertEqual(result["content"][0]["text"], "Event Relay is ready.")
        logs = "\n".join(output.output)
        self.assertIn("user_agent=chatgpt", logs)
        self.assertNotIn("Injected", logs)
        for private_value in ("private-city", "private-subject", "private-session"):
            self.assertNotIn(private_value, logs)

    def test_event_metadata_logs_only_sanitized_client_hint(self):
        endpoint = EventEndpoint(":memory:", b"a" * 32)
        self.addCleanup(endpoint.db.close)
        with self.assertLogs("relay", level="DEBUG") as output:
            events = endpoint.dispatch("events/list", {
                "_meta": {"openai/userAgent": "ChatGPT events/1.0\nInjected",
                          "openai/subject": "private-subject",
                          "openai/session": "private-session"},
            }, authenticated=True)
        self.assertEqual(events["events"][0]["name"], "session.finished")
        logs = "\n".join(output.output)
        self.assertIn("[MCP] event client hint: method=events/list user_agent=other", logs)
        self.assertNotIn("Injected", logs)
        self.assertNotIn("private-subject", logs)
        self.assertNotIn("private-session", logs)

    def test_invalid_or_unbounded_request_metadata_is_rejected(self):
        endpoint = EventEndpoint(":memory:", b"a" * 32)
        self.addCleanup(endpoint.db.close)
        for metadata in ([], {str(index): None for index in range(17)}):
            with self.subTest(metadata_type=type(metadata).__name__):
                with self.assertRaises(Rejected) as rejected:
                    endpoint.dispatch("tools/call", {"name": "relay_status", "arguments": {},
                                            "_meta": metadata}, authenticated=True)
                self.assertEqual(rejected.exception.status, -32602)
                self.assertEqual(rejected.exception.reason, "invalid_request_metadata")

    def test_callback_rejection_logs_origin_but_redacts_unrecognized_path(self):
        endpoint = EventEndpoint(":memory:", b"a" * 32,
                                 approved_urls=["https://subscriber.example.invalid/mcp/*"])
        self.addCleanup(endpoint.db.close)
        params = {"name": "session.finished", "arguments": {"source": "ha-test"},
                  "delivery": {"mode": "webhook",
                               "url": "https://subscriber.example.invalid/other/callback-unique?key=private-query",
                               "secret": "whsec_" + base64.b64encode(b"s" * 32).decode()}}
        with self.assertLogs("relay", level="DEBUG") as output:
            with self.assertRaises(Rejected) as rejected:
                endpoint.dispatch("events/subscribe", params, authenticated=True)
        self.assertEqual(rejected.exception.reason, "callback_not_allowlisted")
        logs = "\n".join(output.output)
        self.assertIn("origin=https://subscriber.example.invalid", logs)
        self.assertIn("candidate_allowlist=<redacted; review callback path privately>", logs)
        for private_value in ("callback-unique", "private-query", params["delivery"]["secret"]):
            self.assertNotIn(private_value, logs)

    def test_observed_openai_callback_prefix_matches_only_child_paths(self):
        prefix = "https://connectors.api.openai.com/webhook/mcp-events/*"
        callback_url = "https://connectors.api.openai.com/webhook/mcp-events/synthetic-id"
        challenge_requests = []

        def mock(url, raw, _headers):
            self.assertEqual(url, callback_url)
            request = json.loads(raw)
            challenge_requests.append(request["challenge"])
            return 200, json.dumps({"challenge": request["challenge"]}).encode()

        endpoint = EventEndpoint(":memory:", b"a" * 32, approved_urls=[prefix],
                                 callback_transport=mock)
        self.addCleanup(endpoint.db.close)
        secret = "whsec_" + base64.b64encode(b"s" * 32).decode()
        params = {"name": "session.finished", "arguments": {"source": "homeassistant"},
                  "delivery": {"mode": "webhook", "url": callback_url, "secret": secret}}
        result = endpoint.dispatch("events/subscribe", params, authenticated=True)
        self.assertTrue(result["id"].startswith("sub_"))
        self.assertEqual(len(challenge_requests), 1)

        bare_directory = params | {"delivery": params["delivery"] | {
            "url": "https://connectors.api.openai.com/webhook/mcp-events"}}
        with self.assertRaises(Rejected) as rejected:
            endpoint.dispatch("events/subscribe", bare_directory, authenticated=True)
        self.assertEqual(rejected.exception.reason, "callback_not_allowlisted")

    def test_callback_challenge_logs_safe_failure_category(self):
        callback_url = "https://subscriber.example.invalid/mcp-events/private-id?private=query"
        secret = "whsec_" + base64.b64encode(b"s" * 32).decode()
        endpoint = EventEndpoint(":memory:", b"a" * 32,
                                 approved_urls=["https://subscriber.example.invalid/mcp-events/*"],
                                 callback_transport=lambda *_: (502, b"private response body"))
        self.addCleanup(endpoint.db.close)
        params = {"name": "session.finished", "arguments": {"source": "homeassistant"},
                  "delivery": {"mode": "webhook", "url": callback_url, "secret": secret}}
        with self.assertLogs("relay", level="DEBUG") as output:
            with self.assertRaises(Rejected) as rejected:
                endpoint.dispatch("events/subscribe", params, authenticated=True)
        self.assertEqual(rejected.exception.reason, "challenge_failed")
        logs = "\n".join(output.output)
        self.assertIn("reason=http_status_5xx", logs)
        for private_value in ("private-id", "private=query", secret, "private response body"):
            self.assertNotIn(private_value, logs)

    def test_http_request_logs_method_negotiation_and_completion_without_raw_headers(self):
        token = b"private-token-" + b"x" * 32
        endpoint = EventEndpoint(":memory:", token)
        self.addCleanup(endpoint.db.close)
        body = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/list",
                           "params": {}}).encode()
        raw = (b"POST /mcp HTTP/1.1\r\nHost: localhost\r\n"
               b"Content-Type: application/json\r\n"
               b"Accept: application/json, text/event-stream\r\n"
               b"Authorization: Bearer " + token +
               f"\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
        handler_type = handler_for(endpoint)
        handler = handler_type.__new__(handler_type)
        handler.rfile = BytesIO(raw)
        handler.wfile = BytesIO()
        handler.client_address = ("127.0.0.1", 0)
        with self.assertLogs("relay", level="DEBUG") as output:
            handler.handle_one_request()
        logs = "\n".join(output.output)
        self.assertIn("[MCP] incoming HTTP request method=POST route=mcp", logs)
        self.assertIn("[MCP] request received: method=tools/list accept_json=True accept_event_stream=True",
                      logs)
        self.assertIn("[MCP] request completed: method=tools/list outcome=success http_status=200", logs)
        self.assertNotIn(token.decode(), logs)

    def test_http_arrival_is_logged_before_authentication_and_for_get(self):
        endpoint = EventEndpoint(":memory:", b"p" * 32)
        self.addCleanup(endpoint.db.close)

        def invoke(raw):
            handler_type = handler_for(endpoint)
            handler = handler_type.__new__(handler_type)
            handler.rfile = BytesIO(raw)
            handler.wfile = BytesIO()
            handler.client_address = ("127.0.0.1", 0)
            handler.handle_one_request()
            return handler.wfile.getvalue()

        bad_auth = (b"POST /mcp HTTP/1.1\r\nHost: local\r\n"
                    b"Authorization: Bearer private-token\r\n\r\n")
        get_request = b"GET /mcp?private=query HTTP/1.1\r\nHost: local\r\n\r\n"
        with self.assertLogs("relay", level="DEBUG") as output:
            invoke(bad_auth)
            invoke(get_request)
        logs = "\n".join(output.output)
        self.assertIn("[MCP] incoming HTTP request method=POST route=mcp", logs)
        self.assertIn("[MCP] HTTP request rejected: stage=authentication status=401", logs)
        self.assertIn("[MCP] incoming HTTP request method=GET route=mcp", logs)
        self.assertNotIn("private=query", logs)
        self.assertNotIn("private-token", logs)

    def test_invalid_http_line_and_unknown_method_are_bounded_arrivals(self):
        endpoint = EventEndpoint(":memory:", b"p" * 32)
        self.addCleanup(endpoint.db.close)

        def invoke(raw):
            handler_type = handler_for(endpoint)
            handler = handler_type.__new__(handler_type)
            handler.rfile = BytesIO(raw)
            handler.wfile = BytesIO()
            handler.client_address = ("127.0.0.1", 0)
            handler.handle_one_request()

        with self.assertLogs("relay", level="DEBUG") as output:
            invoke(b"not a valid request line with private-token\r\n\r\n")
            invoke(b"CUSTOMSECRET /mcp HTTP/1.1\r\nHost: local\r\n\r\n")
        logs = "\n".join(output.output)
        self.assertIn("[MCP] incoming HTTP request rejected: stage=request_parse", logs)
        self.assertIn("[MCP] incoming HTTP request method=OTHER route=mcp", logs)
        self.assertNotIn("private-token", logs)
        self.assertNotIn("CUSTOMSECRET", logs)

    def test_delivery_ledger_stays_bounded_without_stalling_live_subscription(self):
        url, secret = "https://subscriber.example.invalid/events", b"b" * 32
        delivered = []

        def callback(_url, raw, _headers):
            delivered.append(json.loads(raw)["eventId"])
            return 204, b""

        endpoint = EventEndpoint(":memory:", b"a" * 32, approved_url=url,
                                 callback_transport=callback)
        self.addCleanup(endpoint.db.close)
        with endpoint.db:
            endpoint.db.execute(
                "INSERT INTO subscriptions (id,source,url,secret,expires,owner,kind) "
                "VALUES (?,?,?,?,?,?,?)",
                ("subscription", "match", url, secret, 4_000_000_000, "synthetic", "session.finished"),
            )
        for index in range(130):
            event_id = f"event-{index}"
            endpoint._deliver("session.finished", "match", event_id,
                              "2026-12-13T21:00:00Z", {"session_id": event_id})
        self.assertEqual(len(delivered), 130)
        self.assertEqual(endpoint.db.execute(
            "SELECT count(*) FROM delivered WHERE subscription='subscription'").fetchone()[0], 128)
        endpoint._deliver("session.finished", "match", "event-129",
                          "2026-12-13T21:00:00Z", {"session_id": "event-129"})
        self.assertEqual(len(delivered), 130)

    def test_local_subscription_lifecycle(self):
        bearer, secret = b"a" * 32, b"b" * 32
        url = "https://subscriber.example.invalid/mcp-events/callback-1"
        received = []

        def mock(destination, raw, headers):
            self.assertEqual(destination, url)
            signed = (headers["webhook-id"] + "." + headers["webhook-timestamp"] + ".").encode() + raw
            expected = "v1," + base64.b64encode(hmac.digest(secret, signed, "sha256")).decode()
            self.assertEqual(headers["webhook-signature"], expected)
            body = json.loads(raw)
            if body.get("type") == "verification":
                return 200, json.dumps({"challenge": body["challenge"]}).encode()
            self.assertEqual(headers["webhook-id"], body["eventId"])
            received.append((headers["X-MCP-Subscription-Id"], body))
            return 204, b""

        def rpc(endpoint, method, params=None, *, auth=bearer, get_path=None):
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                               "params": params or {}}).encode()
            raw = (b"POST /mcp HTTP/1.1\r\nHost: localhost\r\n"
                   b"Content-Type: application/json\r\nAuthorization: Bearer " + auth
                   + f"\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
            if get_path is not None:
                raw = f"GET {get_path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode()
            handler_type = handler_for(endpoint)
            handler = handler_type.__new__(handler_type)
            handler.rfile = BytesIO(raw)
            handler.wfile = BytesIO()
            handler.client_address = ("127.0.0.1", 0)
            handler.handle_one_request()
            headers, data = handler.wfile.getvalue().split(b"\r\n\r\n", 1)
            return json.loads(data) if data else int(headers.split()[1])

        with TemporaryDirectory() as temporary:
            path = Path(temporary) / "subscriptions.sqlite"
            endpoint = EventEndpoint(path, bearer,
                                     approved_urls=["https://subscriber.example.invalid/mcp-events/*"],
                                     callback_transport=mock)
            delivery = {"mode": "webhook", "url": url}
            params = {"name": "session.finished", "arguments": {"source": "match"},
                      "delivery": delivery | {"secret": "whsec_" + base64.b64encode(secret).decode()}}
            try:
                self.assertEqual(rpc(endpoint, "events/list", auth=b"bad"), 401)
                self.assertEqual(rpc(endpoint, None, get_path="/mcp"), 405)
                for path_suffix in ("", "/mcp"):
                    self.assertEqual(rpc(endpoint, None, get_path=
                                         "/.well-known/oauth-protected-resource" + path_suffix), 404)
                self.assertEqual(rpc(endpoint, "initialize")["result"]["capabilities"],
                                 {"events": {}, "tools": {}})
                self.assertEqual(rpc(endpoint, "tools/list")["result"]["tools"][0]["name"],
                                 "relay_status")
                self.assertEqual(rpc(endpoint, "tools/call", {"name": "relay_status", "arguments": {},
                                                               "_meta": {"openai/locale": "en-US",
                                                                         "openai/userAgent": "ChatGPT/test"}})
                                 ["result"]["content"][0]["text"], "Event Relay is ready.")
                self.assertEqual(rpc(endpoint, "tools/list", auth=b"bad"), 401)
                self.assertEqual(rpc(endpoint, "events/list")["result"]["events"][0]["name"],
                                 "session.finished")
                blocked = params | {"delivery": params["delivery"] | {"url": "https://127.0.0.1/"}}
                self.assertEqual(rpc(endpoint, "events/subscribe", blocked)["error"]["code"], -32015)
                subscription = rpc(endpoint, "events/subscribe", params | {"_meta": {
                    "openai/userAgent": "ChatGPT/test"}})["result"]["id"]
                self.assertEqual(rpc(endpoint, "events/subscribe", params)["result"]["id"], subscription)
            finally:
                endpoint.db.close()

            disabled = EventEndpoint(path, bearer,
                                     approved_urls=["https://subscriber.example.invalid/mcp-events/*"])
            try:
                other = params | {"arguments": {"source": "disabled"}}
                self.assertEqual(rpc(disabled, "events/subscribe", other)["error"]["code"], -32015)
            finally:
                disabled.db.close()

            endpoint = EventEndpoint(path, bearer,
                                     approved_urls=["https://subscriber.example.invalid/mcp-events/*"],
                                     callback_transport=mock)
            producer_token = b"p" * 32
            metadata = {"source": "match", "session_id": "session-1",
                        "timestamp": "2026-12-13T14:54:00Z"}
            try:
                relay = Relay(producer_token, endpoint)
                self.assertEqual(submit_completion(relay, producer_token, **metadata), 202)
                self.assertEqual(submit_completion(relay, producer_token, **metadata), 200)
                submit_completion(relay, producer_token, **(metadata | {"source": "different"}))
                relay.tick(0)
                # New relay instance exercises the persisted per-subscription ledger.
                replay = Relay(producer_token, endpoint)
                submit_completion(replay, producer_token, **metadata)
                replay.tick(1)
                self.assertEqual(len(received), 1)
                sid, event = received[0]
                self.assertEqual(sid, subscription)
                self.assertEqual(event["name"], "session.finished")
                self.assertEqual(event["timestamp"], metadata["timestamp"])
                self.assertEqual(event["data"], {"source": "match", "session_id": "session-1",
                                                 "outcome": "unknown"})
                self.assertEqual(rpc(endpoint, "events/unsubscribe",
                                     params | {"delivery": delivery})["result"], {})
                submit_completion(relay, producer_token, **(metadata | {"session_id": "session-2"}))
                relay.tick(2)
                self.assertEqual(len(received), 1)
            finally:
                endpoint.db.close()
