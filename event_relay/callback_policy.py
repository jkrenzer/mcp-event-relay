"""Canary callback policy. A reviewed resolver and TLS sender must be injected."""
from ipaddress import ip_address
import re
from time import monotonic
from urllib.parse import urlsplit

from .core import MAX_BODY


class CallbackPolicy:
    """Pass the original TLS hostname and a checked numeric address separately.

    The resolver and sender must honor the absolute deadline. The sender must
    connect directly to the given address on 443, verify TLS for the hostname,
    avoid proxies and redirects, and enforce max_response before buffering.
    No real resolver or sender is supplied by the pilot.
    """

    def __init__(self, approved_url, *, resolve, send):
        if (type(approved_url) is not str or len(approved_url) > 1024
                or not re.fullmatch(r"https://[A-Za-z0-9.-]+/[^\x00-\x20\x7f\\#]*",
                                    approved_url) or not approved_url.isascii()):
            raise ValueError("invalid approved callback")
        parsed = urlsplit(approved_url)
        if not parsed.hostname or "." not in parsed.hostname:
            raise ValueError("invalid approved callback hostname")
        self._url = approved_url
        self._host = parsed.hostname
        self._target = parsed.path + ("?" + parsed.query if parsed.query else "")
        self._resolve = resolve
        self._send = send

    def __call__(self, url, body, headers):
        if url != self._url or type(body) is not bytes or len(body) > MAX_BODY:
            raise OSError("callback request rejected")
        deadline = monotonic() + 2
        answers = self._resolve(self._host, deadline=deadline)
        if not 1 <= len(answers) <= 16:
            raise OSError("callback DNS answer count rejected")
        try:
            addresses = [ip_address(answer) for answer in answers]
        except ValueError:
            raise OSError("callback address rejected") from None
        # IPv4 only for the first canary. Reject mixed public/private answers.
        if any(ip.version != 4 or not ip.is_global or ip.is_multicast for ip in addresses):
            raise OSError("callback address rejected")
        if monotonic() >= deadline:
            raise TimeoutError("callback resolution deadline exceeded")
        status, response = self._send(
            self._host, str(addresses[0]), self._target, body, headers,
            deadline=deadline, max_response=MAX_BODY,
        )
        if monotonic() >= deadline:
            raise TimeoutError("callback deadline exceeded")
        if (type(status) is not int or not 200 <= status < 300
                or type(response) is not bytes or len(response) > MAX_BODY):
            raise OSError("callback response rejected")
        return status, response
