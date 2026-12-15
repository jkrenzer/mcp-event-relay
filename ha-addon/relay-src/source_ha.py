"""Read-only Home Assistant frame source."""
import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Protocol

from .core import Rejected, load_object
from .sources import SourceRecord


class WebSocketPort(Protocol):
    """A trusted, size-bounded WebSocket client. No framing is implemented here."""
    def recv(self, timeout: float) -> str: ...
    def send(self, message: str) -> None: ...
    def close(self) -> None: ...


class HAEventSubscription:
    """Read-only HA application handshake over an injected WebSocket port."""

    def __init__(self, socket: WebSocketPort, token: str):
        self._socket = socket
        self._closed = False
        try:
            if (type(token) is not str or not 1 <= len(token) <= 1024
                    or not token.isascii() or any(ord(char) < 33 for char in token)):
                raise Rejected(401)
            if self._receive()[0].get("type") != "auth_required":
                raise Rejected(401)
            self._send({"type": "auth", "access_token": token})
            if self._receive()[0].get("type") != "auth_ok":
                raise Rejected(401)
            self._send({"id": 1, "type": "subscribe_events", "event_type": "state_changed"})
            self._expect_result(1)
        except (OSError, EOFError, Rejected):
            self._closed = True
            socket.close()
            raise

    def _send(self, payload):
        self._socket.send(json.dumps(payload, separators=(",", ":")))

    def _receive(self):
        frame = self._socket.recv(timeout=1)
        if type(frame) is not str or len(frame) > 2048:
            raise Rejected(413)
        try:
            raw = frame.encode("utf-8")
        except UnicodeError:
            raise Rejected(400) from None
        return load_object(raw), raw

    def _expect_result(self, message_id):
        response, _ = self._receive()
        if (response.get("type") != "result" or type(response.get("id")) is not int
                or response["id"] != message_id or response.get("success") is not True):
            raise Rejected(403)

    def read(self):
        if self._closed:
            return None
        try:
            frame, raw = self._receive()
        except TimeoutError:
            return None
        if (frame.get("type") != "event" or type(frame.get("id")) is not int
                or frame["id"] != 1):
            return None
        if type(frame.get("event")) is not dict:
            raise Rejected(400)
        return raw if frame["event"].get("event_type") == "state_changed" else None

    def close(self):
        if self._closed:
            return
        self._closed = True
        try:
            self._send({"id": 2, "type": "unsubscribe_events", "subscription": 1})
            # Events already queued may arrive before the acknowledgment.
            for _ in range(3):
                result, _ = self._receive()
                if result.get("type") == "result" and type(result.get("id")) is int and result["id"] == 2:
                    return
        except (OSError, EOFError, Rejected):
            pass
        finally:
            self._socket.close()


class HomeAssistantSource:
    """Read-only state_changed fixture using a caller-identified entity set."""

    def __init__(self, entity_ids):
        self._entity_ids = frozenset(entity_ids)

    def decode(self, raw):
        frame = load_object(raw)
        if frame.get("type") != "event" or type(frame.get("event")) is not dict:
            raise Rejected(400)
        event = frame["event"]
        if event.get("event_type") != "state_changed":
            return None
        data = event.get("data")
        if type(data) is not dict or type(data.get("entity_id")) is not str:
            raise Rejected(400)
        if data["entity_id"] not in self._entity_ids:
            return None
        context = event.get("context")
        if type(context) is not dict:
            raise Rejected(400)
        timestamp = event.get("time_fired")
        if type(timestamp) is not str or not re.fullmatch(
                r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
                r"(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})", timestamp):
            raise Rejected(400)
        try:
            occurred = datetime.fromisoformat(timestamp).astimezone(timezone.utc)
        except (ValueError, OverflowError):
            raise Rejected(400) from None
        # This preserves all fields of the allowed event subject to redaction
        # and envelope bounds. Context alone can span several state changes.
        # Use the complete original event for replay identity across re-encoding.
        canonical = json.dumps(event, sort_keys=True, separators=(",", ":")).encode()
        return SourceRecord("ha.state_changed", hashlib.sha256(canonical).hexdigest(),
                            occurred.isoformat().replace("+00:00", "Z"), event)
