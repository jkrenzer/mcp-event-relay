"""Canary callback policy. A reviewed resolver and TLS sender must be injected."""
from ipaddress import ip_address
import re
from time import monotonic
from urllib.parse import urlsplit

from .core import MAX_BODY


class CallbackFailure(OSError):
    """Safe, stable category for a failed outbound callback stage."""

    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


class CallbackPolicy:
    """Pass the original TLS hostname and a checked numeric address separately.

    The resolver and sender must honor the absolute deadline. The sender must
    connect directly to the given address on 443, verify TLS for the hostname,
    avoid proxies and redirects, and enforce max_response before buffering.
    No real resolver or sender is supplied by the pilot.
    """

    def __init__(self, approved_url=None, *, approved_urls=(), resolve, send):
        if approved_url is not None:
            self._validate_url(approved_url)
        self._url = approved_url
        if (type(approved_urls) not in (list, tuple)
                or len(approved_urls) + (approved_url is not None) > 16):
            raise ValueError("callback allowlist must contain at most 16 URL patterns")
        patterns = ([approved_url] if approved_url is not None else []) + list(approved_urls)
        if any(type(pattern) is not str for pattern in patterns) or len(set(patterns)) != len(patterns):
            raise ValueError("callback allowlist entries must be unique strings")
        self._patterns = tuple(self._validate_pattern(pattern) for pattern in approved_urls)
        self._resolve = resolve
        self._send = send

    @staticmethod
    def _validate_url(url):
        if (type(url) is not str or len(url) > 1024 or not url.isascii()
                or not re.fullmatch(r"https://[A-Za-z0-9.-]+(?::443)?/[^\x00-\x20\x7f\\#]*"
                                    r"(?:\?[^\x00-\x20\x7f\\#]*)?", url)):
            raise ValueError("callback must be an absolute HTTPS URL on port 443")
        parsed = urlsplit(url)
        if (not parsed.hostname or "." not in parsed.hostname or parsed.username is not None
                or parsed.password is not None or parsed.fragment or parsed.port not in (None, 443)):
            raise ValueError("invalid callback URL")
        return parsed

    @classmethod
    def _validate_pattern(cls, pattern):
        if type(pattern) is not str or len(pattern) > 1024 or not pattern.isascii():
            raise ValueError("invalid callback allowlist entry")
        wildcard = pattern.endswith("/*")
        if "*" in (pattern[:-2] if wildcard else pattern):
            raise ValueError("callback wildcard is only allowed as a final path prefix")
        if not wildcard:
            parsed = cls._validate_url(pattern)
            return (pattern, parsed.hostname, parsed.path, False)
        parsed = cls._validate_url(pattern[:-2] + "/x")
        if parsed.query or not cls._canonical_path(parsed.path):
            raise ValueError("callback path prefix must be canonical and cannot contain a query")
        return (pattern, parsed.hostname, parsed.path[:-1], True)

    @staticmethod
    def _canonical_path(path):
        """Reject path spellings that proxies or servers may normalize differently."""
        if type(path) is not str or not path.startswith("/") or "%" in path or "\\" in path:
            return False
        if path == "/":
            return True
        segments = path[1:].split("/")
        if segments[-1] == "":
            segments.pop()
        return bool(segments) and all(
            segment not in ("", ".", "..") and re.fullmatch(r"[A-Za-z0-9._~-]+", segment)
            for segment in segments
        )

    def _allowed(self, url, parsed):
        if self._url is not None and url == self._url:
            return True
        for pattern, host, path, wildcard in self._patterns:
            if not wildcard and url == pattern:
                return True
            if (wildcard and parsed.hostname == host and self._canonical_path(parsed.path)
                    and len(parsed.path) > len(path) and parsed.path.startswith(path)):
                return True
        return False

    def is_allowed(self, url):
        try:
            parsed = self._validate_url(url)
        except ValueError:
            return False
        return self._allowed(url, parsed)

    def __call__(self, url, body, headers):
        try:
            parsed = self._validate_url(url)
        except ValueError:
            raise OSError("callback URL rejected") from None
        if not self._allowed(url, parsed):
            raise OSError("callback URL is not allowlisted")
        if type(body) is not bytes or len(body) > MAX_BODY:
            raise OSError("callback request rejected")
        host = parsed.hostname
        target = parsed.path + ("?" + parsed.query if parsed.query else "")
        deadline = monotonic() + 2
        try:
            answers = self._resolve(host, deadline=deadline)
        except TimeoutError:
            raise CallbackFailure("dns_timeout") from None
        except OSError:
            raise CallbackFailure("dns_failure") from None
        if not 1 <= len(answers) <= 16:
            raise CallbackFailure("dns_answer_count_rejected")
        try:
            addresses = [ip_address(answer) for answer in answers]
        except ValueError:
            raise CallbackFailure("dns_address_rejected") from None
        # IPv4 only for the first canary. Reject mixed public/private answers.
        if any(ip.version != 4 or not ip.is_global or ip.is_multicast for ip in addresses):
            raise CallbackFailure("dns_address_rejected")
        if monotonic() >= deadline:
            raise CallbackFailure("dns_timeout")
        try:
            status, response = self._send(
                host, str(addresses[0]), target, body, headers,
                deadline=deadline, max_response=MAX_BODY,
            )
        except CallbackFailure:
            raise
        except TimeoutError:
            raise CallbackFailure("callback_timeout") from None
        except OSError:
            raise CallbackFailure("callback_transport_failed") from None
        if monotonic() >= deadline:
            raise CallbackFailure("callback_timeout")
        if type(status) is not int or not 100 <= status <= 599:
            raise CallbackFailure("callback_response_invalid")
        if 300 <= status < 400:
            raise CallbackFailure("redirect_rejected")
        if not 200 <= status < 300:
            raise CallbackFailure(f"http_status_{status // 100}xx")
        if type(response) is not bytes or len(response) > MAX_BODY:
            raise CallbackFailure("callback_response_invalid")
        return status, response
