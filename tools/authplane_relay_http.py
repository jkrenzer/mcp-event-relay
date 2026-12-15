"""Positive loopback-only AuthPlane-to-Relay HTTP check."""
from contextlib import closing
from http.client import HTTPConnection
from http.server import HTTPServer
import json
from threading import Thread
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from jwt.algorithms import RSAAlgorithm

from event_relay.introspection import IntrospectionClient
from event_relay.mcp_test import EventEndpoint, handler_for
from event_relay.oauth import OAuthResource
from event_relay.signed_oauth import AuthPlaneTokenVerifier

RESOURCE = "https://relay.fixture.invalid/mcp"
FIXTURE_ADDRESS = "93.184.215.14"


def verifier_from_jwks(jwks):
    # The key comes from the fixed, fixture-CA-authenticated JWKS endpoint.
    keys = jwks["keys"]
    if len(keys) != 1 or keys[0].get("kty") != "RSA":
        raise SystemExit("fixture issuer did not publish exactly one RSA public key")
    public_key = RSAAlgorithm.from_jwk(keys[0]).public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return AuthPlaneTokenVerifier(public_key)


def check_relay_http(context, issuer, jwks, client, owner, token):
    verifier = verifier_from_jwks(jwks)
    calls = []

    def fixture_dial(sock, address):
        if address != FIXTURE_ADDRESS:
            raise OSError("unexpected address in loopback fixture")
        sock.connect(("127.0.0.1", 9443))
        calls.append(True)

    introspection = IntrospectionClient(
        "https://127.0.0.1/oauth/introspect", client["client_id"], client["client_secret"],
        resolve=lambda *_args, **_kwargs: [FIXTURE_ADDRESS],
    )
    oauth = OAuthResource(
        issuer=issuer, resource=RESOURCE,
        metadata_url="https://relay.fixture.invalid/.well-known/oauth-protected-resource/mcp",
        owners={owner: {"fixture"}}, introspect=introspection,
        verify_token=verifier,
    )
    endpoint = EventEndpoint(":memory:", oauth=oauth)
    with (
        closing(endpoint.db),
        HTTPServer(("127.0.0.1", 0), handler_for(endpoint)) as relay,
        patch("event_relay.private_runtime._dial", fixture_dial),
        patch("event_relay.private_runtime.ssl.create_default_context", return_value=context),
    ):
        relay.timeout = 4
        worker = Thread(target=relay.handle_request, daemon=True)
        worker.start()
        connection = HTTPConnection("127.0.0.1", relay.server_port, timeout=5)
        try:
            connection.request("POST", "/mcp",
                               '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}',
                               {"Content-Type": "application/json", "Authorization": "Bearer " + token})
            with connection.getresponse() as response:
                status = response.status
                value = json.loads(response.read(4096)) if status == 200 else {}
        finally:
            connection.close()
            worker.join(timeout=5)
        if (worker.is_alive() or status != 200 or calls != [True]
                or value.get("result", {}).get("capabilities") != {"events": {}}):
            raise SystemExit(f"Relay HTTP initialization failed: status={status}, issuer_calls={len(calls)}")
        print("PASS real Relay HTTP initialize with RS256 and active AuthPlane HTTPS introspection")
