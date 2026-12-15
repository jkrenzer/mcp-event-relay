"""Offline-only validation of a synthetic OAuth scenario; no secret inputs."""
import json
import sys
import time

from .core import Rejected, unique_object
from .introspection import check_provider
from .oauth import OAuthResource, https_url

MAX_FIXTURE = 4096
FIELDS = {"mode", "upstream", "resource", "metadata_url", "issuer", "provider",
          "claims", "discovery_origins", "forwarding_origins", "forward_via_tunnel"}
PROVIDER_FIELDS = {"issuer", "authorization_endpoint", "token_endpoint", "registration_endpoint",
                   "introspection_endpoint", "code_challenge_methods_supported",
                   "response_types_supported", "token_endpoint_auth_methods_supported",
                   "introspection_endpoint_auth_methods_supported",
                   "client_id_metadata_document_supported"}
CLAIM_FIELDS = {"active", "iss", "aud", "exp", "iat", "nbf", "resource", "scope", "sub"}


def fixture_origin(url):
    parts = https_url(url)
    if not parts.hostname.endswith(".invalid"):
        raise ValueError("fixture hosts must use .invalid")
    port = parts.port
    return f"https://{parts.hostname}" + (f":{port}" if port not in (443, None) else "")


def origins(values):
    if type(values) is not list or len(values) > 8:
        raise ValueError("invalid origin list")
    result = set()
    for value in values:
        origin = fixture_origin(value)
        if value not in (origin, origin + "/"):
            raise ValueError("origin list must not include paths")
        result.add(origin)
    if len(result) != len(values):
        raise ValueError("duplicate origin")
    return result


def check_fixture(data):
    if type(data) is not dict or set(data) != FIELDS:
        raise ValueError("invalid fixture fields")
    provider, claims = data["provider"], data["claims"]
    if (type(provider) is not dict or provider.keys() - PROVIDER_FIELDS
            or type(claims) is not dict or claims.keys() - CLAIM_FIELDS
            or claims.get("sub") != "fixture-owner" or type(data["forward_via_tunnel"]) is not bool):
        raise ValueError("invalid synthetic provider or claims")
    upstream = fixture_origin(data["upstream"])
    fixture_origin(data["resource"])
    metadata = fixture_origin(data["metadata_url"])
    issuer = fixture_origin(data["issuer"])
    trusted = origins(data["discovery_origins"])
    forwarding = origins(data["forwarding_origins"])
    if not {metadata, issuer} - {upstream} <= trusted:
        raise ValueError("missing exact discovery origin")
    provider_origins = {fixture_origin(value) for name, value in provider.items()
                        if name == "issuer" or name.endswith("_endpoint")}
    if provider_origins - {issuer} - trusted - forwarding:
        raise ValueError("unapproved provider endpoint origin")
    endpoints = check_provider(provider, data["issuer"], mode=data["mode"],
                               approved_origins=trusted | forwarding)
    if data["forward_via_tunnel"]:
        # Introspection is a resource-server call. It is not a forwarded
        # authorization, token or registration endpoint.
        used = {fixture_origin(url) for key, url in endpoints.items()
                if key != "introspection_endpoint"}
        if not used - {upstream} <= forwarding:
            raise ValueError("missing exact forwarding origin")
    elif forwarding:
        raise ValueError("unused forwarding approval")
    oauth = OAuthResource(issuer=data["issuer"], resource=data["resource"],
                          metadata_url=data["metadata_url"], owners={"fixture-owner": {"fixture"}},
                          introspect=lambda _: claims)
    oauth.authenticate(["Bearer synthetic-fixture"])
    return {"preflight": "passed", "mode": data["mode"],
            "discovery_origins_checked": len(trusted), "forwarding_origins_checked": len(forwarding),
            "network_checked": False}


def example():
    issuer = "https://issuer.example.invalid"
    resource = "https://relay.example.invalid/mcp"
    now = int(time.time())
    return {
        "mode": "cimd", "upstream": resource, "resource": resource,
        "metadata_url": "https://relay.example.invalid/.well-known/oauth-protected-resource/mcp",
        "issuer": issuer, "discovery_origins": [issuer], "forwarding_origins": [],
        "forward_via_tunnel": False,
        "provider": {"issuer": issuer, "authorization_endpoint": issuer + "/authorize",
                     "token_endpoint": issuer + "/token", "introspection_endpoint": issuer + "/introspect",
                     "code_challenge_methods_supported": ["S256"], "response_types_supported": ["code"],
                     "token_endpoint_auth_methods_supported": ["none"],
                     "introspection_endpoint_auth_methods_supported": ["client_secret_basic"],
                     "client_id_metadata_document_supported": True},
        "claims": {"active": True, "iss": issuer, "aud": resource, "sub": "fixture-owner",
                   "scope": "relay:events", "iat": now, "exp": now + 60},
    }


def main(argv):
    if argv == ["--example"]:
        print(json.dumps(example()))
        return 0
    if argv != ["--stdin"]:
        print("Use --example or --stdin with a sanitized .invalid fixture.", file=sys.stderr)
        return 2
    try:
        raw = sys.stdin.buffer.read(MAX_FIXTURE + 1)
        if len(raw) > MAX_FIXTURE:
            raise ValueError("oversized fixture")
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
        print(json.dumps(check_fixture(data)))
    except (ValueError, Rejected, TypeError, RecursionError):
        print('{"preflight":"rejected"}')
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
