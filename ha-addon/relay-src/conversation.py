"""Local reply intake for one trusted, independently authenticated scope."""
from dataclasses import dataclass
import hmac
from threading import Lock

from .core import NAME, Receiver, Rejected, Relay, load_object


@dataclass(frozen=True)
class Reply:
    scope: str
    reply_id: str
    event_id: str
    message: str


class Conversation:
    """Keep events and replies private to one configured scope."""

    def __init__(self, scope: str, event_token: bytes, reply_token: bytes,
                 receiver: Receiver, capacity: int = 128):
        if not NAME.fullmatch(scope) or len(reply_token) < 32 or event_token == reply_token:
            raise ValueError("invalid scope or direction credentials")
        self._scope = scope
        self._reply_token = reply_token
        self._events = Relay(event_token, receiver, capacity)
        self._capacity = capacity
        self._replies: dict[str, Reply] = {}
        self._lock = Lock()

    def intake_event(self, body: bytes, token: bytes) -> int:
        with self._lock:
            return self._events.intake(body, token)

    def tick(self, now: float) -> None:
        self._events.tick(now)

    def intake_reply(self, body: bytes, token: bytes) -> int:
        if type(token) is not bytes or not hmac.compare_digest(token, self._reply_token):
            raise Rejected(401)
        data = load_object(body)
        try:
            if not isinstance(data, dict) or set(data) != {
                "scope", "reply_id", "event_id", "message"
            }:
                raise ValueError()
            for key in ("scope", "reply_id", "event_id"):
                if not isinstance(data[key], str) or not NAME.fullmatch(data[key]):
                    raise ValueError()
            message = data["message"]
            if not isinstance(message, str) or not 1 <= len(message) <= 512:
                raise ValueError()
            message.encode("utf-8")
            reply = Reply(**data)
        except (ValueError, RecursionError):
            raise Rejected(400) from None

        with self._lock:
            if reply.scope != self._scope or reply.event_id not in self._events.records:
                raise Rejected(404)
            previous = self._replies.get(reply.reply_id)
            if previous is not None:
                if previous != reply:
                    raise Rejected(409)
                return 200
            if len(self._replies) >= self._capacity:
                raise Rejected(503)
            self._replies[reply.reply_id] = reply
            return 202

    def replies(self, token: bytes) -> tuple[Reply, ...]:
        if type(token) is not bytes or not hmac.compare_digest(token, self._reply_token):
            raise Rejected(401)
        with self._lock:
            return tuple(self._replies.values())
