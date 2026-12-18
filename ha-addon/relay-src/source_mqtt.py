"""Exact-topic MQTT frame source."""
import hashlib
import json
import logging
from dataclasses import dataclass
from typing import Callable, Protocol

from .core import MAX_BODY, Rejected, load_object
from .sources import SourceRecord, valid_id

LOG = logging.getLogger("relay")


def _safe_topic(value):
    if type(value) is not str:
        return "unknown"
    return "".join(char if char.isascii() and 33 <= ord(char) <= 126 else "?"
                   for char in value[:128]) or "unknown"


def exact_topics(topics):
    try:
        topics = tuple(topics) if type(topics) is not str else ()
    except TypeError:
        raise ValueError("MQTT topics must be a sequence") from None
    if (not 1 <= len(topics) <= 16
            or any(type(topic) is not str or not 1 <= len(topic) <= 128 or not topic.isascii()
                   or any(ord(char) < 33 or ord(char) > 126 or char in "+#" for char in topic)
                   or topic.startswith("$") for topic in topics)
            or len(set(topics)) != len(topics)):
        raise ValueError("MQTT topics must be exact")
    return tuple(sorted(topics))


@dataclass(frozen=True)
class BrokerMessage:
    topic: str
    payload: bytes
    retained: bool
    acknowledge: Callable[[], None] | None = None


class BrokerPort(Protocol):
    """Trusted MQTT client shim. Operations must finish within their timeout."""
    def subscribe(self, topics: tuple[str, ...], *, qos: int, timeout: float) -> tuple[int, ...]: ...
    def receive(self, *, timeout: float) -> BrokerMessage | None: ...
    def unsubscribe(self, topics: tuple[str, ...], *, timeout: float) -> None: ...
    def disconnect(self) -> None: ...


class MQTTSubscription:
    """Subscription lifecycle over an injected MQTT client, without publishing."""

    def __init__(self, broker: BrokerPort, topics):
        self._broker = broker
        self._closed = False
        self._pending = None
        try:
            self._topics = exact_topics(topics)
            grants = broker.subscribe(self._topics, qos=1, timeout=1)
            if (type(grants) is not tuple or len(grants) != len(self._topics)
                    or any(type(qos) is not int or qos != 1 for qos in grants)):
                raise Rejected(403)
        except (ValueError, OSError, EOFError, Rejected):
            self._closed = True
            broker.disconnect()
            raise

    def read(self):
        if self._closed:
            return None
        if self._pending is not None:
            raise RuntimeError("previous MQTT message is awaiting acknowledgment")
        try:
            message = self._broker.receive(timeout=1)
        except TimeoutError:
            return None
        if message is None:
            return None
        if message.retained is not False or message.topic not in self._topics:
            LOG.debug("[MQTT] message filtered topic=%s reason=%s",
                      _safe_topic(message.topic),
                      "retained" if message.retained is not False else "unsubscribed_topic")
            if message.acknowledge is not None:
                message.acknowledge()
            return None
        payload = load_object(message.payload)
        if set(payload) != {"id", "timestamp", "payload"}:
            raise Rejected(400)
        # Always bind the topic to transport metadata, never a payload field.
        raw = json.dumps(payload | {"topic": message.topic}, separators=(",", ":")).encode()
        if len(raw) > MAX_BODY:
            raise Rejected(413)
        self._pending = message.acknowledge
        return raw

    def acknowledge(self):
        acknowledge, self._pending = self._pending, None
        if acknowledge is not None:
            acknowledge()

    def close(self):
        if self._closed:
            return
        self._closed = True
        self._pending = None
        try:
            self._broker.unsubscribe(self._topics, timeout=1)
        finally:
            self._broker.disconnect()


class MQTTSource:
    """Local broker fixture. Publisher supplies an ID stable across redelivery."""

    def __init__(self, topics):
        self._topics = frozenset(exact_topics(topics))

    def decode(self, raw):
        frame = load_object(raw)
        if set(frame) != {"topic", "id", "timestamp", "payload"} or type(frame["topic"]) is not str:
            raise Rejected(400)
        topic = frame["topic"]
        if topic not in self._topics:
            return None
        if not valid_id(frame["id"]):
            raise Rejected(400)
        identity = hashlib.sha256(json.dumps([topic, frame["id"]]).encode()).hexdigest()
        return SourceRecord("mqtt.message", identity, frame["timestamp"],
                            {"topic": topic, "payload": frame["payload"]})
