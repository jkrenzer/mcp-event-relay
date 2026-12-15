"""Owner and event-scoped bearer access for independently provisioned tokens."""
import hashlib
import hmac

from .core import NAME, Rejected
from .oauth import Principal, TOKEN

EVENT_NAMES = frozenset({"session.finished", "relay.source.v1"})


def grant_set(values, *, kind):
    if (type(values) is not list or not 1 <= len(values) <= 16
            or any(type(value) is not str or not NAME.fullmatch(value) for value in values)
            or len(set(values)) != len(values)):
        raise ValueError(f"invalid bearer {kind} grant")
    return frozenset(values)


class ScopedBearer:
    metadata_path = None

    def __init__(self, grants):
        if type(grants) is not list or not 1 <= len(grants) <= 16:
            raise ValueError("invalid bearer grant list")
        self._tokens = {}
        self._principals = {}
        for grant in grants:
            if type(grant) is not dict or set(grant) != {"owner", "token", "sources", "events"}:
                raise ValueError("invalid bearer grant")
            owner, token = grant["owner"], grant["token"]
            if (type(owner) is not str or not NAME.fullmatch(owner) or owner == "synthetic"
                    or owner in self._principals or type(token) is not str
                    or not 32 <= len(token) <= 256 or not token.isascii()
                    or not TOKEN.fullmatch(token.encode("ascii"))):
                raise ValueError("invalid bearer owner or token")
            sources = grant_set(grant["sources"], kind="source")
            events = grant_set(grant["events"], kind="event")
            if not events <= EVENT_NAMES:
                raise ValueError("unknown MCP event in bearer grant")
            digest = hashlib.sha256(token.encode("ascii")).digest()
            if digest in self._tokens:
                raise ValueError("duplicate bearer token")
            principal = Principal(owner, sources, events)
            self._tokens[digest] = principal
            self._principals[owner] = principal

    @property
    def owners(self):
        return {owner: principal.sources for owner, principal in self._principals.items()}

    def allows(self, owner, event, source):
        principal = self._principals.get(owner)
        return principal is not None and principal.allows(event, source)

    def authenticate(self, authorization):
        if len(authorization) != 1:
            raise Rejected(401)
        header = authorization[0]
        if not header.isascii() or not 39 <= len(header) <= 263 or header[:7].lower() != "bearer ":
            raise Rejected(401)
        digest = hashlib.sha256(header[7:].encode("ascii")).digest()
        for candidate, principal in self._tokens.items():
            if hmac.compare_digest(candidate, digest):
                return principal
        raise Rejected(401)

    def challenge(self, status):
        return 'Bearer realm="event-relay"'
