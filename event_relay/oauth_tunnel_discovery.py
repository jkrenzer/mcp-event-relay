"""Metadata-only OAuth binding for the dedicated Relay discovery canary."""
import os
import re
import secrets

from .core import Rejected
from .oauth import OAuthResource, https_url
from .private_runtime import private_runtime

METADATA = "/.well-known/oauth-protected-resource"
LOCAL_ORIGIN = "http://127.0.0.1:8765"


def reviewed_url(value, *, fixture=False):
    parsed = https_url(value)
    host = parsed.hostname
    if (not re.fullmatch(r"[a-z0-9][a-z0-9.-]*\.[a-z][a-z0-9-]*", host)
            or ".." in host or parsed.port not in (None, 443)
            or not re.fullmatch(r"[a-zA-Z0-9._~/-]*", parsed.path)
            or any(part in (".", "..") for part in parsed.path.split("/"))):
        raise ValueError("use a canonical HTTPS DNS URL")
    reserved = host.endswith((".invalid", ".localhost", ".local", ".test", ".example"))
    reserved |= any(host == name or host.endswith("." + name)
                    for name in ("example.com", "example.net", "example.org"))
    if reserved and not fixture:
        raise ValueError("fixture hosts are unavailable in tunnel mode")
    return parsed


class DiscoveryOAuth(OAuthResource):
    def __init__(self, *, resource, issuer, issuer_origin, fixture=False):
        resource_url = reviewed_url(resource, fixture=fixture)
        issuer_url = reviewed_url(issuer, fixture=fixture)
        if issuer_origin != "https://" + issuer_url.netloc:
            raise ValueError("issuer origin differs from the reviewed origin")
        metadata_path = METADATA + resource_url.path.rstrip("/")
        super().__init__(issuer=issuer, resource=resource,
                         metadata_url="https://" + resource_url.netloc + metadata_path,
                         owners={}, introspect=self.deny)
        self.metadata_path = metadata_path

    @staticmethod
    def deny(_):
        raise Rejected(401)

    def authenticate(self, authorization):
        raise Rejected(401)

    def challenge(self, status):
        # The pinned tunnel rewrites the private metadata URL for the product.
        return f'Bearer resource_metadata="{LOCAL_ORIGIN}{self.metadata_path}", scope="relay:events"'


def main():
    try:
        oauth = DiscoveryOAuth(
            resource=os.environ["RELAY_OAUTH_RESOURCE"],
            issuer=os.environ["RELAY_OAUTH_ISSUER"],
            issuer_origin=os.environ["RELAY_OAUTH_ISSUER_ORIGIN"],
        )
    except (KeyError, ValueError):
        raise SystemExit("OAuth discovery requires reviewed HTTPS resource and issuer inputs") from None
    with private_runtime(":memory:", None, secrets.token_bytes(32), oauth=oauth, port=8765) as (server, _):
        server.serve_forever()


if __name__ == "__main__":
    main()
