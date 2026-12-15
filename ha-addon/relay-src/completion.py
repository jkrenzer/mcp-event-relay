"""Simulated completion producer. Accept only synthetic session metadata."""
import hashlib
import json

from .core import NAME, Rejected, Relay, SessionFinished, encode


def submit_completion(relay: Relay, token: bytes, *, source: str, session_id: str,
                      timestamp: str, outcome: str = "unknown") -> int:
    if any(type(value) is not str or not NAME.fullmatch(value)
           for value in (source, session_id)):
        raise Rejected(400)
    identity = json.dumps(["session.finished", source, session_id], separators=(",", ":"))
    event_id = hashlib.sha256(identity.encode("ascii")).hexdigest()
    return relay.intake(encode(SessionFinished(event_id, source, session_id, timestamp, outcome)),
                        token)
