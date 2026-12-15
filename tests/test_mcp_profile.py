import base64
import hmac
from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from event_relay.completion import submit_completion
from event_relay.core import Relay
from event_relay.mcp_test import EventEndpoint, handler_for


class MCPProfileTests(unittest.TestCase):
    def test_local_subscription_lifecycle(self):
        bearer, secret = b"a" * 32, b"b" * 32
        url = "https://subscriber.example.invalid/fixture"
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
            endpoint = EventEndpoint(path, bearer, approved_url=url, callback_transport=mock)
            delivery = {"mode": "webhook", "url": url}
            params = {"name": "session.finished", "arguments": {"source": "match"},
                      "delivery": delivery | {"secret": "whsec_" + base64.b64encode(secret).decode()}}
            try:
                self.assertEqual(rpc(endpoint, "events/list", auth=b"bad"), 401)
                self.assertEqual(rpc(endpoint, None, get_path="/mcp"), 405)
                for path_suffix in ("", "/mcp"):
                    self.assertEqual(rpc(endpoint, None, get_path=
                                         "/.well-known/oauth-protected-resource" + path_suffix), 404)
                self.assertEqual(rpc(endpoint, "initialize")["result"]["capabilities"], {"events": {}})
                self.assertEqual(rpc(endpoint, "events/list")["result"]["events"][0]["name"],
                                 "session.finished")
                blocked = params | {"delivery": params["delivery"] | {"url": "https://127.0.0.1/"}}
                self.assertEqual(rpc(endpoint, "events/subscribe", blocked)["error"]["code"], -32015)
                subscription = rpc(endpoint, "events/subscribe", params)["result"]["id"]
                self.assertEqual(rpc(endpoint, "events/subscribe", params)["result"]["id"], subscription)
            finally:
                endpoint.db.close()

            disabled = EventEndpoint(path, bearer, approved_url=url)
            try:
                other = params | {"arguments": {"source": "disabled"}}
                self.assertEqual(rpc(disabled, "events/subscribe", other)["error"]["code"], -32015)
            finally:
                disabled.db.close()

            endpoint = EventEndpoint(path, bearer, approved_url=url, callback_transport=mock)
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
