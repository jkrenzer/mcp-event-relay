"""Signed session completion on the shared, bounded source webhook route."""
from collections import deque
from hashlib import sha256
import json
from time import monotonic, time

from .core import Rejected
from .source_webhook import WebhookSource
from .sources import SourceRecord, valid_id

OUTCOMES = ("success", "failure", "cancelled", "unknown")


class SessionCompletionWebhook(WebhookSource):
    def __init__(self, secret, *, package, session, clock=time, rate_clock=monotonic):
        if not valid_id(package) or not valid_id(session):
            raise ValueError("invalid completion package or session")
        super().__init__(secret, {"session.finished"}, clock=clock)
        self._package = package
        self._session = session
        self._rate_clock = rate_clock
        self._accepted = deque()

    def verified_record(self, raw, **signature_fields):
        record = super().verified_record(raw, **signature_fields)
        payload = record.data
        if (type(payload) is not dict or set(payload) != {"package", "session_id", "turn_id", "outcome"}
                or not valid_id(payload["turn_id"]) or payload["outcome"] not in OUTCOMES):
            raise Rejected(400)
        if payload["package"] != self._package or payload["session_id"] != self._session:
            raise Rejected(403)
        now = self._rate_clock()
        while self._accepted and now - self._accepted[0] >= 60:
            self._accepted.popleft()
        if len(self._accepted) >= 16:
            raise Rejected(429)
        self._accepted.append(now)
        identity = json.dumps([self._package, self._session, payload["turn_id"]], separators=(",", ":"))
        return SourceRecord(record.kind, sha256(identity.encode("ascii")).hexdigest(),
                            record.timestamp, payload)
