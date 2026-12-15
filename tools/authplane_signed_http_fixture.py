"""Signed-token conformance through Relay's HTTP handler and introspection client."""
from contextlib import closing
from io import BytesIO
import json
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from event_relay.introspection import IntrospectionClient
from event_relay.mcp_test import EventEndpoint, handler_for
from event_relay.oauth import OAuthResource
from event_relay.signed_oauth import AuthPlaneTokenVerifier

ISSUER = "https://issuer.fixture.invalid"
RESOURCE = "https://relay.fixture.invalid/mcp"


class SignedHttpFixture(unittest.TestCase):
    def test_signature_and_active_introspection_are_required(self):
        trusted = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        foreign = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public = trusted.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        verifier = AuthPlaneTokenVerifier(public)
        now = int(time.time())
        valid = {"iss": ISSUER, "aud": [RESOURCE], "sub": "fixture-owner",
                 "scope": "relay:events", "iat": now - 1, "exp": now + 60}
        active = valid | {"aud": RESOURCE, "active": True}
        expected = {}
        seen = []

        def send(host, address, path, body, headers, **options):
            self.assertEqual((host, address, path), ("issuer.fixture.invalid", "93.184.215.14", "/introspect"))
            self.assertEqual(headers["Authorization"], "Basic Zml4dHVyZTpzeW50aGV0aWM=")
            token, = parse_qs(body.decode())["token"]
            seen.append(token)
            reply = expected[token]
            if reply is None:
                raise OSError("fixture issuer unavailable")
            return 200, json.dumps(reply).encode()

        introspect = IntrospectionClient(ISSUER + "/introspect", "fixture", "synthetic",
                                         resolve=lambda *args, **kwargs: ["93.184.215.14"], send=send)
        oauth = OAuthResource(
            issuer=ISSUER, resource=RESOURCE,
            metadata_url="https://relay.fixture.invalid/.well-known/oauth-protected-resource/mcp",
            owners={"fixture-owner": {"fixture"}}, introspect=introspect, verify_token=verifier,
        )
        endpoint = EventEndpoint(":memory:", oauth=oauth)
        with closing(endpoint.db), patch.object(endpoint, "dispatch", wraps=endpoint.dispatch) as dispatch:
            handler_type = handler_for(endpoint)
            cases = [
                ("valid", valid, trusted, "RS256", active, 200, True),
                ("bad-signature", valid, foreign, "RS256", active, 401, False),
                ("wrong-algorithm", valid, trusted, "PS256", active, 401, False),
                ("wrong-issuer", valid | {"iss": RESOURCE}, trusted, "RS256", active, 401, False),
                ("multi-audience", valid | {"aud": [RESOURCE, ISSUER]}, trusted, "RS256", active, 401, False),
                ("expired", valid | {"exp": now - 1}, trusted, "RS256", active, 401, False),
                ("future", valid | {"nbf": now + 60}, trusted, "RS256", active, 401, False),
                ("wrong-scope", valid | {"scope": "other:events"}, trusted, "RS256", active, 401, True),
                ("subject-mismatch", valid, trusted, "RS256", active | {"sub": "other-owner"}, 401, True),
                ("inactive", valid, trusted, "RS256", {"active": False}, 401, True),
                ("unavailable", valid, trusted, "RS256", None, 503, True),
            ]
            for name, claims, key, algorithm, response, status, calls_issuer in cases:
                with self.subTest(case=name):
                    token = jwt.encode(claims, key, algorithm=algorithm)
                    expected[token] = response
                    seen.clear()
                    dispatch.reset_mock()
                    body = b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'
                    handler = handler_type.__new__(handler_type)
                    request = (
                        f"POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\n"
                        f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n"
                    )
                    handler.rfile = BytesIO(request.encode("ascii") + body)
                    handler.wfile = BytesIO()
                    handler.client_address = ("127.0.0.1", 0)
                    handler.handle_one_request()
                    self.assertEqual(int(handler.wfile.getvalue().split()[1]), status)
                    self.assertEqual(seen, [token] if calls_issuer else [])
                    if status == 200:
                        dispatch.assert_called_once()
                        self.assertEqual(dispatch.call_args.args[2].owner, "fixture-owner")
                    else:
                        dispatch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
