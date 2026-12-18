"""Signed webhook source, loaded only when configured."""
import base64
import hashlib
import hmac
import re
import time

from .core import MAX_BODY, Rejected, load_object
from .sources import SourceRecord, valid_id


class WebhookSource:
    """Verify an exact sender's Standard Webhooks-style v1 signature."""

    def __init__(self, secret, kinds, *, clock=time.time):
        if type(secret) is not bytes or not 32 <= len(secret) <= 64:
            raise ValueError("invalid webhook signing key")
        self._secret = secret
        self._kinds = frozenset(kinds)
        self._clock = clock

    def decode(self, raw):
        # A registered webhook must enter through verified_record.
        raise Rejected(401)

    def verified_record(self, raw, *, message_id, timestamp, signature):
        if type(raw) is not bytes or len(raw) > MAX_BODY:
            raise Rejected(413)
        if (not valid_id(message_id) or type(timestamp) is not str
                or not re.fullmatch("[0-9]{1,12}", timestamp)
                or abs(self._clock() - int(timestamp)) > 60
                or type(signature) is not str or not signature.isascii() or len(signature) != 47):
            raise Rejected(401)
        signed = f"{message_id}.{timestamp}.".encode() + raw
        expected = "v1," + base64.b64encode(hmac.digest(self._secret, signed, "sha256")).decode()
        if not hmac.compare_digest(signature, expected):
            raise Rejected(401)
        data = load_object(raw)
        if (set(data) != {"type", "timestamp", "payload"} or not valid_id(data["type"])
                or data["type"] not in self._kinds):
            raise Rejected(400)
        return SourceRecord(data["type"], message_id, data["timestamp"], data["payload"])

    def ingest_webhook(self, registry, owner, source, raw, deliver, **signature_fields):
        if registry._sources.get((owner, source)) is not self:
            raise Rejected(404)
        timestamp = signature_fields.get("timestamp")
        record = self.verified_record(raw, **signature_fields)
        return registry._accept(
            owner, source, record, deliver,
            replay_id=signature_fields["message_id"],
            replay_digest=hashlib.sha256(raw).digest(),
            replay_expires=int(timestamp) + 61,
            now=int(self._clock()),
        )
