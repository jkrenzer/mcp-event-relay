"""Canary callback policy. A reviewed resolver and TLS sender must be injected."""
from ipaddress import ip_address, ip_network
import logging
import re
from time import monotonic
from urllib.parse import urlsplit

from .core import MAX_BODY

LOG = logging.getLogger("relay")
LOCAL_NETWORKS = tuple(ip_network(value) for value in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"))
IPV6_GLOBAL_UNICAST = ip_network("2000::/3")
IPV6_SPECIAL_USE = tuple(ip_network(value) for value in (
    "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"))
IPV4_SPECIAL_USE = tuple(ip_network(value) for value in (
    "0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24",
    "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "240.0.0.0/4"))


def is_private_unicast(ip):
    local = (ip.version == 4 and any(ip in network for network in LOCAL_NETWORKS[:3])
             or ip.version == 6 and ip in LOCAL_NETWORKS[3])
    return local and is_unicast(ip)


def is_unicast(ip):
    return (not ip.is_multicast and not ip.is_loopback and not ip.is_link_local
            and not ip.is_unspecified and not ip.is_reserved
            and (ip.version != 6 or (ip.ipv4_mapped is None and ip.scope_id is None)))


def is_public_unicast(ip):
    if not ip.is_global or not is_unicast(ip):
        return False
    if ip.version == 4:
        return not any(ip in network for network in IPV4_SPECIAL_USE)
    return ip in IPV6_GLOBAL_UNICAST and not any(
        ip in network for network in IPV6_SPECIAL_USE)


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
            if any(type(answer) is not str or len(answer) > 45 or not answer.isascii()
                   for answer in answers):
                raise ValueError("invalid resolver address")
            addresses = [ip_address(answer) for answer in answers]
        except (TypeError, ValueError):
            raise CallbackFailure("dns_address_invalid") from None
        if LOG.isEnabledFor(logging.DEBUG):
            counts = {"ipv4": sum(ip.version == 4 for ip in addresses),
                      "ipv6": sum(ip.version == 6 for ip in addresses),
                      "public": sum(is_public_unicast(ip) for ip in addresses),
                      "local": sum(is_private_unicast(ip) for ip in addresses),
                      "blocked": sum(not is_public_unicast(ip) and not is_private_unicast(ip)
                                     for ip in addresses)}
            LOG.debug("[MCP] callback DNS answers: ipv4=%d ipv6=%d public=%d local=%d blocked=%d",
                      counts["ipv4"], counts["ipv6"], counts["public"], counts["local"], counts["blocked"])
        local_answers = [ip for ip in addresses if is_private_unicast(ip)]
        blocked_other = any(not is_public_unicast(ip) and not is_private_unicast(ip)
                            for ip in addresses)
        # Reject the entire answer set unless every entry is public unicast.
        if local_answers or blocked_other:
            reason = "local_address_not_allowed" if local_answers else "non_public_address_rejected"
            LOG.warning("[MCP] callback DNS rejected: reason=%s count=%d",
                        reason, sum(not is_public_unicast(ip) for ip in addresses))
            if local_answers:
                raise CallbackFailure("dns_local_address_rejected")
            raise CallbackFailure("dns_non_global_address_rejected")
        addresses.sort(key=lambda ip: ip.version != 4)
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
