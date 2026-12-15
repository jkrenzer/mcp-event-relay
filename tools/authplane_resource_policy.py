"""Opt-in resource guard for the isolated AuthPlane fixture proxy."""
import re
from urllib.parse import parse_qsl, urlsplit

from .authplane_loopback_fixture import LoopbackProxy

MAX_FORM = 16_384
RELAY_RESOURCE = "https://relay.fixture.invalid/mcp"
OAUTH_PATHS = frozenset({"/oauth/authorize", "/oauth/token"})


def permits_resource(method, target, headers, body, resource):
    """Check the full parameter list before forwarding the original request."""
    if len(target) > MAX_FORM or len(body) > MAX_FORM:
        return False
    try:
        parts = urlsplit(target)
        if parts.scheme or parts.netloc or parts.fragment or headers.get_all("Transfer-Encoding"):
            return False
        if parts.path == "/oauth/authorize" and method == "GET" and not body:
            encoded = parts.query
            required = ("response_type", "code")
        elif parts.path == "/oauth/token" and method == "POST" and not parts.query:
            content_types = headers.get_all("Content-Type", [])
            if len(content_types) != 1 or content_types[0].lower() != "application/x-www-form-urlencoded":
                return False
            encoded = body.decode("ascii")
            required = ("grant_type", "authorization_code")
        else:
            return False

        if not encoded.isascii() or re.search(r"%(?![0-9a-fA-F]{2})", encoded):
            return False
        pairs = parse_qsl(encoded, keep_blank_values=True, strict_parsing=True,
                          errors="strict", max_num_fields=24)
    except ValueError:
        return False

    form = dict(pairs)
    return (len(form) == len(pairs)
            and form.get("resource") == resource
            and form.get(required[0]) == required[1]
            and not form.keys() & {"request", "request_uri"})


class StrictResourceProxy(LoopbackProxy):
    """Reject malformed or ambiguous OAuth requests before the upstream call."""

    def authorize_forward(self, body):
        if urlsplit(self.path).path not in OAUTH_PATHS:
            return True
        return permits_resource(self.command, self.path, self.headers, body, RELAY_RESOURCE)
