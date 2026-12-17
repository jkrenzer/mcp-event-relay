import base64
import hmac
from io import BytesIO
import json
import tempfile
import time
import unittest
from pathlib import Path

from event_relay.completion import submit_completion
from event_relay.core import Rejected, Relay
from event_relay.introspection import IntrospectionClient, check_provider
from event_relay.mcp_test import EventEndpoint, handler_for
from event_relay.oauth import OAuthResource
from event_relay.sources import SourceRegistry
from event_relay.source_mqtt import MQTTSource


class OAuthTests(unittest.TestCase):
    def test_metadata_preflight_and_pinned_introspection(self):
        issuer = "https://issuer.example.invalid"
        metadata = {"issuer": issuer, "authorization_endpoint": issuer + "/authorize",
                    "token_endpoint": issuer + "/token",
                    "introspection_endpoint": issuer + "/introspect",
                    "code_challenge_methods_supported": ["S256"],
                    "response_types_supported": ["code"],
                    "token_endpoint_auth_methods_supported": ["none"],
                    "introspection_endpoint_auth_methods_supported": ["client_secret_basic"],
                    "client_id_metadata_document_supported": True}
        endpoints = check_provider(metadata, issuer, mode="cimd", approved_origins=set())
        for override in ({"code_challenge_methods_supported": ["plain"]},
                         {"token_endpoint": "https://unknown.example.invalid/token"}):
            with self.assertRaises(ValueError):
                check_provider(metadata | override, issuer, mode="cimd", approved_origins=set())

        def resolver(host, *, deadline):
            self.assertEqual(host, "issuer.example.invalid")
            return ["93.184.215.14"]

        def sender(host, address, path, body, headers, **options):
            self.assertEqual((host, address, path),
                             ("issuer.example.invalid", "93.184.215.14", "/introspect"))
            self.assertEqual(body, b"token=fixture%2Btest&token_type_hint=access_token")
            self.assertEqual(headers["Authorization"], "Basic Zml4dHVyZTpzeW50aGV0aWM=")
            self.assertEqual(options["max_response"], 2048)
            return 200, b'{"active":false}'

        client = IntrospectionClient(endpoints["introspection_endpoint"], "fixture", "synthetic",
                                     resolve=resolver, send=sender)
        self.assertEqual(client("fixture+test"), {"active": False})

    def test_scoped_http_subscription_lifecycle(self):
        issuer = "https://issuer.example.invalid"
        origin = "https://relay.example.invalid"
        resource = origin + "/mcp"
        metadata_path = "/.well-known/oauth-protected-resource/mcp"
        callback = "https://subscriber.example.invalid/events"
        now = int(time.time())
        claims = {"active": True, "iss": issuer, "aud": resource, "exp": now + 60,
                  "iat": now, "scope": "relay:events", "sub": "owner-a"}
        tokens = {"one": claims, "two": claims | {"sub": "owner-b"},
                  "three": claims | {"sub": "owner-c"}}
        oauth = OAuthResource(issuer=issuer, resource=resource, metadata_url=origin + metadata_path,
                              owners={"owner-a": {"fixture"}, "owner-b": {"other"},
                                      "owner-c": {"fixture"}},
                              introspect=lambda token: tokens.get(token, {}))
        shared_key = b"fixture-signing-key" * 2
        received = []

        def signed_reply(url, body, headers):
            self.assertEqual(url, callback)
            prefix = f'{headers["webhook-id"]}.{headers["webhook-timestamp"]}.'.encode()
            signed = base64.b64encode(hmac.digest(shared_key, prefix + body, "sha256")).decode()
            self.assertEqual(headers["webhook-signature"], "v1," + signed)
            payload = json.loads(body)
            if payload.get("type") == "verification":
                return 200, json.dumps({"challenge": payload["challenge"]}).encode()
            received.append(payload)
            return 204, b""

        def request(endpoint, method, params=None, token=None, *, get_path=None):
            handler_type = handler_for(endpoint)
            handler = handler_type.__new__(handler_type)
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                               "params": params or {}}).encode()
            start = f"GET {get_path}" if get_path else "POST /mcp"
            auth = f"Authorization: Bearer {token}\r\n" if token else ""
            handler.rfile = BytesIO(
                (f"{start} HTTP/1.1\r\nHost: localhost\r\n{auth}"
                 f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n").encode() + body)
            handler.wfile = BytesIO()
            handler.client_address = ("127.0.0.1", 0)
            handler.handle_one_request()
            headers, raw = handler.wfile.getvalue().split(b"\r\n\r\n", 1)
            return int(headers.split()[1]), headers, json.loads(raw) if raw else {}

        def endpoint_for(path):
            endpoint = EventEndpoint(path, oauth=oauth, approved_url=callback,
                                     callback_transport=signed_reply)
            self.addCleanup(endpoint.db.close)
            return endpoint

        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "fixture.sqlite"
            endpoint = endpoint_for(path)
            status, _, metadata = request(endpoint, None, get_path=metadata_path)
            self.assertEqual((status, metadata["resource"], metadata["authorization_servers"]),
                             (200, resource, [issuer]))
            status, headers, _ = request(endpoint, "initialize")
            self.assertEqual(status, 401)
            self.assertIn(b"resource_metadata=", headers)
            invalid = [({"iss": resource}, 401), ({"aud": issuer}, 401),
                       ({"resource": issuer}, 401), ({"active": 1}, 401),
                       ({"exp": now}, 401), ({"exp": now + 601}, 401),
                       ({"nbf": now + 60}, 401), ({"scope": "unrelated"}, 403),
                       ({"sub": "unknown"}, 403)]
            for changes, expected in invalid:
                tokens["bad"] = claims | changes
                self.assertEqual(request(endpoint, "initialize", token="bad")[0], expected)
            self.assertEqual(request(endpoint, "initialize", token="one")[0], 200)
            listed = request(endpoint, "tools/list", token="one")[2]["result"]["tools"]
            self.assertEqual([tool["name"] for tool in listed], ["relay_status"])
            self.assertEqual(request(endpoint, "tools/call", {"name": "relay_status"},
                                     token="one")[2]["result"]["content"][0]["text"],
                             "Event Relay is ready.")
            self.assertEqual(request(endpoint, "tools/list", token="bad")[0], 403)
            delivery = {"mode": "webhook", "url": callback}
            params = {"name": "session.finished", "arguments": {"source": "fixture"},
                      "delivery": delivery | {"secret": "whsec_" + base64.b64encode(shared_key).decode()}}
            denied = request(endpoint, "events/subscribe", params, token="two")[2]
            self.assertEqual(denied["error"]["code"], -32001)
            created = request(endpoint, "events/subscribe", params, token="one")[2]["result"]
            endpoint.db.close()
            endpoint = endpoint_for(path)
            owner = oauth.authenticate(["Bearer one"])
            other = oauth.authenticate(["Bearer two"])
            self.assertEqual(endpoint.list_subscriptions(owner)[0]["id"], created["id"])
            self.assertEqual(endpoint.list_subscriptions(other), [])
            with self.assertRaises(Rejected):
                endpoint.delete_subscription(other, created["id"])

            producer = b"p" * 32
            relay = Relay(producer, endpoint)
            fields = {"source": "fixture", "session_id": "done",
                      "timestamp": "2026-12-13T21:00:00Z"}
            self.assertEqual(submit_completion(relay, producer, **fields), 202)
            self.assertEqual(submit_completion(relay, producer, **fields), 200)
            relay.tick(0)
            self.assertEqual(received[0]["data"], {"source": "fixture", "session_id": "done",
                                                   "outcome": "unknown"})
            removed = request(endpoint, "events/unsubscribe",
                              params | {"delivery": delivery}, token="one")[2]
            self.assertEqual(removed["result"], {})
            submit_completion(relay, producer, **(fields | {"session_id": "next"}))
            relay.tick(1)
            self.assertEqual(len(received), 1)

            source_params = params | {"name": "relay.source.v1"}
            source_sid = request(endpoint, "events/subscribe", source_params,
                                 token="one")[2]["result"]["id"]
            overlapping_sid = request(endpoint, "events/subscribe", source_params,
                                      token="three")[2]["result"]["id"]
            self.assertNotEqual(source_sid, overlapping_sid)
            with self.assertRaises(Rejected):
                endpoint.set_subscription_context(other, source_sid, "Wrong owner")
            endpoint.set_subscription_context(owner, source_sid, "Review after receipt")
            endpoint.db.close()
            endpoint = endpoint_for(path)
            self.assertEqual(endpoint.list_subscriptions(owner)[0]["context"], "Review after receipt")
            registry = SourceRegistry()
            self.addCleanup(registry.close)
            registry.register("owner-a", "fixture", MQTTSource({"fixture/state"}))
            raw = json.dumps({"topic": "fixture/state", "id": "message-1", "timestamp": fields["timestamp"],
                              "payload": {"x-api-key": "omitted", "temperature": 19.5}}).encode()
            deliver = lambda event: endpoint.receive_source("owner-a", event)
            self.assertEqual(registry.ingest("owner-a", "fixture", raw, deliver), 202)
            self.assertEqual(registry.ingest("owner-a", "fixture", raw, deliver), 200)
            self.assertEqual(len(received), 2)
            event = received[-1]
            self.assertEqual(event["name"], "relay.source.v1")
            self.assertEqual(event["eventId"], event["data"]["id"])
            self.assertEqual(event["data"]["producer"]["payload"]["payload"], {"temperature": 19.5})
            self.assertEqual(event["data"]["subscription_context"],
                             {"author": "owner-a", "text": "Review after receipt"})
            endpoint.delete_subscription(owner, source_sid)
            self.assertEqual(endpoint.list_subscriptions(owner), [])
            endpoint.db.close()
