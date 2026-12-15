"""Offline-only checks using synthetic introspection responses."""
import base64
import hashlib
from io import BytesIO
import json
from types import SimpleNamespace
from urllib.parse import parse_qs, urlencode
import unittest
from unittest.mock import Mock, patch

from event_relay.mcp_test import handler_for
from event_relay.oauth import OAuthResource

ISSUER = "https://issuer.fixture.invalid"
RELAY = "https://relay.fixture.invalid/mcp"
OTHER = "https://other.fixture.invalid/mcp"
NOW = 1_800_000_000
REDIRECT = "https://client.fixture.invalid/callback"


def authorization_forms(resource, *, client_id, state, verifier, code):
    """Build both forms without I/O. Only the two synthetic resources are valid."""
    if resource not in (RELAY, OTHER):
        raise ValueError("unexpected fixture resource")
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode("ascii")).digest()
    ).decode("ascii").rstrip("=")
    shared = {"client_id": client_id, "redirect_uri": REDIRECT, "resource": resource}
    return (
        urlencode(shared | {
            "response_type": "code", "scope": "relay:events", "state": state,
            "code_challenge_method": "S256", "code_challenge": challenge,
        }),
        urlencode(shared | {
            "grant_type": "authorization_code", "code": code, "code_verifier": verifier,
        }),
    )


def require_signed_single_audience(verified_claims, resource):
    """Check claims supplied by a signature verifier, never decoded JWT text."""
    if (resource not in (RELAY, OTHER) or verified_claims.get("iss") != ISSUER
            or verified_claims.get("aud") not in (resource, [resource])):
        raise ValueError("wrong signed issuer or audience")


class AuthPlaneClaimsFixture(unittest.TestCase):
    def test_exact_resource_at_both_oauth_steps(self):
        # RFC 7636 Appendix B vector. The real run generates a fresh verifier.
        inputs = {
            "client_id": "synthetic-browser", "state": "synthetic-state",
            "verifier": "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", "code": "synthetic-code",
        }
        for resource in (RELAY, OTHER):
            with self.subTest(resource=resource):
                authorize, exchange = authorization_forms(resource, **inputs)
                auth_params = parse_qs(authorize, strict_parsing=True)
                token_params = parse_qs(exchange, strict_parsing=True)
                for params in (auth_params, token_params):
                    self.assertEqual(params["resource"], [resource])
                    self.assertEqual(params["redirect_uri"], [REDIRECT])
                self.assertEqual(auth_params["code_challenge"], [
                    "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                ])
        with self.assertRaises(ValueError):
            authorization_forms(ISSUER, **inputs)

    def test_truncated_introspection_cannot_override_signed_audience(self):
        for resource in (RELAY, OTHER):
            require_signed_single_audience({"iss": ISSUER, "aud": [resource]}, resource)
        for claims in ({"iss": ISSUER, "aud": [RELAY, OTHER]},
                       {"iss": ISSUER, "aud": OTHER},
                       {"iss": OTHER, "aud": RELAY}):
            with self.subTest(claims=claims), self.assertRaises(ValueError):
                require_signed_single_audience(claims, RELAY)


    def test_introspection_contract_and_dispatch_boundary(self):
        positive = {
            "active": True, "iss": ISSUER, "aud": RELAY, "sub": "fixture-owner",
            "scope": "relay:events", "iat": NOW, "exp": NOW + 120,
        }
        cases = {
            "relay": (positive, 200),
            "bad-signature": (positive, 401),
            "signed-broad-audience": (positive, 401),
            "signed-wrong-issuer": (positive, 401),
            "signed-expired": (positive, 401),
            "signed-wrong-scope": (positive, 401),
            "foreign-inactive": ({"active": False}, 401),
            "revoked": ({"active": False}, 401),
            "foreign-audience": (positive | {"aud": OTHER}, 401),
            "multiple-audiences": (positive | {"aud": [RELAY, OTHER]}, 401),
            "missing-issuer": ({k: v for k, v in positive.items() if k != "iss"}, 401),
            "missing-issued-at": ({k: v for k, v in positive.items() if k != "iat"}, 401),
            "wrong-issuer": (positive | {"iss": OTHER}, 401),
            "expired": (positive | {"exp": NOW}, 401),
            "too-long": (positive | {"exp": NOW + 601}, 401),
            "wrong-scope": (positive | {"scope": "other:events"}, 403),
            "unknown-owner": (positive | {"sub": "fixture-stranger"}, 403),
        }
        # This double represents the output of a trusted verifier. The separate
        # Linux fixture verified real AuthPlane signatures against its JWKS.
        signed = {"relay": positive, "signed-broad-audience": positive | {"aud": [RELAY, OTHER]},
                  "signed-wrong-issuer": positive | {"iss": OTHER},
                  "signed-expired": positive | {"exp": NOW},
                  "signed-wrong-scope": positive | {"scope": "other:events"}}

        def combined_claims(token):
            introspected = cases[token][0]
            verified = signed.get(token)
            if verified is None:
                return {"active": False} if token == "bad-signature" else introspected
            try:
                require_signed_single_audience(verified, RELAY)
            except ValueError:
                return {"active": False}
            if any(verified.get(key) != introspected.get(key)
                   for key in ("iss", "sub", "scope", "iat", "exp")):
                return {"active": False}
            return introspected

        oauth = OAuthResource(
            issuer=ISSUER, resource=RELAY,
            metadata_url="https://relay.fixture.invalid/.well-known/oauth-protected-resource/mcp",
            owners={"fixture-owner": {"fixture"}},
            introspect=combined_claims,
        )
        dispatch = Mock(return_value={})
        endpoint = SimpleNamespace(oauth=oauth, dispatch=dispatch)
        body = b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'
        with patch("event_relay.oauth.time.time", return_value=NOW):
            for token, (_, expected) in cases.items():
                with self.subTest(case=token):
                    dispatch.reset_mock()
                    handler_type = handler_for(endpoint)
                    handler = handler_type.__new__(handler_type)
                    request = (
                        f"POST /mcp HTTP/1.1\r\nHost: localhost\r\n"
                        f"Authorization: Bearer {token}\r\nContent-Type: application/json\r\n"
                        f"Content-Length: {len(body)}\r\n\r\n"
                    )
                    handler.rfile = BytesIO(request.encode("ascii") + body)
                    handler.wfile = BytesIO()
                    handler.client_address = ("127.0.0.1", 0)
                    handler.handle_one_request()
                    headers, raw = handler.wfile.getvalue().split(b"\r\n\r\n", 1)
                    self.assertEqual(int(headers.split()[1]), expected)
                    if expected == 200:
                        self.assertEqual(json.loads(raw)["result"], {})
                        dispatch.assert_called_once()
                        self.assertEqual(dispatch.call_args.args[2].owner, "fixture-owner")
                    else:
                        dispatch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
