"""MCP resource-server OAuth boundary. The issuer owns authorization and PKCE."""
from dataclasses import dataclass
import re
import time
from urllib.parse import urlsplit

from .core import NAME, Rejected, valid_owner

SCOPE = "relay:events"
TOKEN = re.compile(rb"[A-Za-z0-9._~+/-]+={0,2}")


def https_url(value):
    if (type(value) is not str or len(value) > 512 or not value.isascii()
            or any(ord(char) < 33 or char in '"\\' for char in value)):
        raise ValueError("invalid HTTPS identifier")
    parsed = urlsplit(value)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.fragment or parsed.query):
        raise ValueError("invalid HTTPS identifier")
    return parsed


@dataclass(frozen=True)
class Principal:
    owner: str
    sources: frozenset[str]
    events: frozenset[str] | None = None

    def allows(self, event, source):
        return source in self.sources and (self.events is None or event in self.events)


class OAuthResource:
    """Validate RFC 7662-style results from an explicitly trusted introspector.

    The introspector must authenticate to the configured issuer, verify HTTPS,
    bound its request, reject redirects and return parsed claims. It is injected
    here. For providers with lossy introspection claims, supply a verifier bound
    to a trusted key. Both signed and introspected claims must then agree.
    """

    def __init__(self, *, issuer, resource, metadata_url, owners, introspect, verify_token=None, event_grants=None):
        https_url(issuer)
        resource_parts = https_url(resource)
        metadata_parts = https_url(metadata_url)
        if (resource_parts.netloc != metadata_parts.netloc
                or not metadata_parts.path.startswith("/.well-known/oauth-protected-resource")):
            raise ValueError("metadata must be on the resource origin")
        self.issuer = issuer
        self.resource = resource
        self.metadata_url = metadata_url
        self.metadata_path = metadata_parts.path
        self.owners = {subject: frozenset(sources) for subject, sources in owners.items()}
        if any(not valid_owner(subject) or subject == "synthetic"
               or any(not NAME.fullmatch(source) for source in sources)
               for subject, sources in self.owners.items()):
            raise ValueError("invalid owner or source grant")
        self.event_grants = {owner: frozenset(events) for owner, events in (event_grants or {}).items()}
        if self.event_grants.keys() - self.owners.keys():
            raise ValueError("OAuth event grant has no owner")
        self.introspect = introspect
        self.verify_token = verify_token

    def allows(self, owner, event, source):
        return Principal(owner, self.owners.get(owner, ()), self.event_grants.get(owner)).allows(event, source)

    def metadata(self):
        return {"resource": self.resource, "authorization_servers": [self.issuer],
                "scopes_supported": [SCOPE], "bearer_methods_supported": ["header"]}

    def challenge(self, status):
        error = ', error="insufficient_scope"' if status == 403 else ""
        return f'Bearer resource_metadata="{self.metadata_url}", scope="{SCOPE}"{error}'

    def authenticate(self, authorization):
        if (len(authorization) != 1 or len(authorization[0]) > 4096
                or not authorization[0].isascii() or authorization[0][:7].lower() != "bearer "
                or not TOKEN.fullmatch(authorization[0][7:].encode("ascii"))):
            raise Rejected(401)
        token = authorization[0][7:]
        if self.verify_token is not None:
            try:
                signed = self.verify_token(token, issuer=self.issuer, resource=self.resource)
            except ValueError:
                raise Rejected(401) from None
        try:
            claims = self.introspect(token)
        except (OSError, ValueError):
            raise Rejected(503) from None
        if type(claims) is not dict or claims.get("active") is not True:
            raise Rejected(401)
        if self.verify_token is not None and (
            type(signed) is not dict or signed.get("aud") not in (self.resource, [self.resource])
            or "cnf" in claims
            or any(type(signed.get(key)) is not type(claims.get(key))
                   or signed.get(key) != claims.get(key)
                   for key in ("iss", "sub", "scope", "iat", "exp"))
        ):
            raise Rejected(401)
        now = int(time.time())
        expiry, issued = claims.get("exp"), claims.get("iat")
        # Restrict the fixture to one exact resource audience and ten-minute tokens.
        if (claims.get("iss") != self.issuer
                or claims.get("aud") not in (self.resource, [self.resource])
                or claims.get("resource", self.resource) != self.resource
                or type(expiry) is not int or type(issued) is not int
                or not issued <= now < expiry <= issued + 600):
            raise Rejected(401)
        not_before = claims.get("nbf", issued)
        if type(not_before) is not int or not_before > now:
            raise Rejected(401)
        scope, subject = claims.get("scope"), claims.get("sub")
        if (type(scope) is not str or len(scope) > 512 or SCOPE not in scope.split(" ")
                or type(subject) is not str or subject not in self.owners):
            raise Rejected(403)
        return Principal(subject, self.owners[subject], self.event_grants.get(subject))
