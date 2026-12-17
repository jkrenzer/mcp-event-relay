"""Transport-independent intake and delivery; no external effects."""
from dataclasses import dataclass
from datetime import datetime
import hashlib
import hmac
import json
import re
from threading import Lock
from typing import Protocol

MAX_BODY = 2048
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
AUTHPLANE_SUBJECT = re.compile(r"[A-Za-z0-9_-]{22}\Z")


def valid_owner(value):
    """Accept Relay names and AuthPlane's opaque base64url subjects."""
    return type(value) is str and bool(NAME.fullmatch(value) or AUTHPLANE_SUBJECT.fullmatch(value))



class Rejected(ValueError):
    def __init__(self, status: int, *, reason=None):
        self.status = status
        self.reason = reason
        super().__init__(str(status))


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


@dataclass(frozen=True)
class Event:
    event_id: str
    source: str
    turn_id: str
    outcome: str
    event_type: str = "coding.agent.turn_stopped"


@dataclass(frozen=True)
class SessionFinished:
    event_id: str
    source: str
    session_id: str
    timestamp: str
    outcome: str
    event_type: str = "session.finished"


RelayEvent = Event | SessionFinished


def encode(event: RelayEvent) -> bytes:
    if type(event) not in (Event, SessionFinished):
        raise Rejected(400)
    if validate_event(event.__dict__) is not type(event):
        raise Rejected(400)
    body = json.dumps(event.__dict__, sort_keys=True, separators=(",", ":")).encode()
    if len(body) > MAX_BODY:
        raise Rejected(413)
    return body


def load_object(body: bytes) -> dict:
    if type(body) is not bytes:
        raise Rejected(400)
    if len(body) > MAX_BODY:
        raise Rejected(413)
    try:
        data = json.loads(body.decode("utf-8"), object_pairs_hook=unique_object)
        if not isinstance(data, dict):
            raise ValueError()
        return data
    except (ValueError, RecursionError):
        raise Rejected(400) from None


def validate_event(data: dict) -> type[Event] | type[SessionFinished]:
    if any(type(value) is not str for value in data.values()):
        raise Rejected(400)
    common = {"event_id", "event_type", "source", "outcome"}
    kind = data.get("event_type")
    if kind == "session.finished" and set(data) == common | {"session_id", "timestamp"}:
        identity = "session_id"
        timestamp = data["timestamp"]
        if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", timestamp):
            raise Rejected(400)
        try:
            datetime.fromisoformat(timestamp)
        except ValueError:
            raise Rejected(400) from None
        model = SessionFinished
    elif kind == "coding.agent.turn_stopped" and set(data) == common | {"turn_id"}:
        identity = "turn_id"
        model = Event
    else:
        raise Rejected(400)
    if data["outcome"] not in ("success", "unknown", "cancelled", "failure"):
        raise Rejected(400)
    if any(not NAME.fullmatch(data[field]) for field in ("event_id", "source", identity)):
        raise Rejected(400)
    return model


def parse(body: bytes) -> RelayEvent:
    data = load_object(body)
    return validate_event(data)(**data)


def synthetic_event(source: str, turn_id: str, outcome: str = "unknown") -> Event:
    """One logical stop per source/turn; changing outcome conflicts, not duplicates."""
    identity = json.dumps([source, turn_id], separators=(",", ":")).encode()
    event = Event(hashlib.sha256(identity).hexdigest(), source, turn_id, outcome)
    encode(event)
    return event


class Receiver(Protocol):
    def receive(self, event: RelayEvent) -> None:
        """Acknowledge idempotently or raise OSError for retryable failure."""


class MockReceiver:
    def __init__(self, failures: int = 0):
        self.failures = failures
        self.events: dict[str, RelayEvent] = {}

    def receive(self, event: RelayEvent) -> None:
        if self.failures:
            self.failures -= 1
            raise OSError("synthetic delivery failure")
        previous = self.events.get(event.event_id)
        if previous is not None and previous != event:
            raise ValueError("receiver ID conflict")
        self.events[event.event_id] = event


@dataclass
class Delivery:
    event: RelayEvent
    attempts: int = 0
    state: str = "pending"
    next_due: float = 0


class Relay:
    def __init__(self, token: bytes, receiver: Receiver, capacity: int = 128,
                 max_attempts: int = 3):
        if len(token) < 32 or not 1 <= capacity <= 1024 or not 1 <= max_attempts <= 5:
            raise ValueError("invalid bounded configuration")
        self._token = token
        self.receiver = receiver
        self.capacity = capacity
        self.max_attempts = max_attempts
        self.records: dict[str, Delivery] = {}
        self._lock = Lock()

    def intake(self, body: bytes, token: bytes) -> int:
        if type(token) is not bytes or not hmac.compare_digest(token, self._token):
            raise Rejected(401)
        event = parse(body)
        with self._lock:
            previous = self.records.get(event.event_id)
            if previous:
                if previous.event != event:
                    raise Rejected(409)
                return 200
            if len(self.records) >= self.capacity:
                raise Rejected(503)
            self.records[event.event_id] = Delivery(event)
        return 202

    def tick(self, now: float) -> None:
        """One attempt per eligible event per tick; caller supplies monotonic time.

        Receiver adapters must bound their own I/O duration. Pilot uses no I/O.
        """
        with self._lock:
            for record in self.records.values():
                if record.state != "pending" or now < record.next_due:
                    continue
                record.attempts += 1
                try:
                    self.receiver.receive(record.event)
                except OSError:
                    if record.attempts >= self.max_attempts:
                        record.state = "failed"
                    else:
                        record.next_due = now + 2 ** (record.attempts - 1)
                else:
                    record.state = "delivered"
