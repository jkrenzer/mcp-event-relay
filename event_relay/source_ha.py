"""Read-only Home Assistant frame source."""
from collections import deque
import hashlib
import json
import logging
import re
from datetime import datetime, timezone
from time import monotonic
from typing import Protocol

from .core import Rejected, load_object
from .sources import SourceRecord

LOG = logging.getLogger("relay")


def _log_atom(value, *, limit=64):
    if type(value) is not str:
        return "unknown"
    return "".join(char if char.isascii() and (char.isalnum() or char in "._-") else "?"
                   for char in value[:limit]) or "unknown"


class WebSocketPort(Protocol):
    """A trusted, size-bounded WebSocket client. No framing is implemented here."""
    def recv(self, timeout: float) -> str: ...
    def send(self, message: str) -> None: ...
    def close(self) -> None: ...


class HAEventAllowlist:
    """Bounded exact names and trailing prefix wildcards."""

    def __init__(self, entries):
        if type(entries) is not list or len(entries) > 16:
            raise ValueError("HA event allowlist must be a list of up to 16 entries")
        if any(type(entry) is not str or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}\*?", entry)
               for entry in entries) or len(set(entries)) != len(entries):
            raise ValueError("HA event entries must be unique names or nonempty prefixes followed by *")
        self.exact = frozenset(entry for entry in entries if not entry.endswith("*"))
        self.prefixes = tuple(entry[:-1] for entry in entries if entry.endswith("*"))

    def matches(self, event_type):
        return type(event_type) is str and (event_type in self.exact or event_type.startswith(self.prefixes))

    def subscriptions(self):
        # One catch-all avoids duplicate delivery when patterns overlap.
        return (None,) if self.prefixes else tuple(sorted(self.exact))


class HAEventSubscription:
    """Read-only HA application handshake over an injected WebSocket port."""

    def __init__(self, socket: WebSocketPort, token: str, *, allowlist=None,
                 source_name="homeassistant"):
        self._socket = socket
        self._closed = False
        self._allowlist = allowlist if allowlist is not None else HAEventAllowlist(["state_changed"])
        self._source_name = _log_atom(source_name)
        self._subscriptions = dict(enumerate(self._allowlist.subscriptions(), start=1))
        self._pending = deque()
        if not self._subscriptions:
            self._closed = True
            socket.close()
            return
        deadline = monotonic() + 5
        try:
            if (type(token) is not str or not 1 <= len(token) <= 1024
                    or not token.isascii() or any(ord(char) < 33 for char in token)):
                raise Rejected(401)
            if self._receive(deadline=deadline)[0].get("type") != "auth_required":
                raise Rejected(401)
            self._send({"type": "auth", "access_token": token})
            if self._receive(deadline=deadline)[0].get("type") != "auth_ok":
                raise Rejected(401)
            for session_id, event_type in self._subscriptions.items():
                request = {"id": session_id, "type": "subscribe_events"}
                if event_type is not None:
                    request["event_type"] = event_type
                self._send(request)
                self._expect_result(session_id, deadline)
        except (OSError, EOFError, Rejected):
            self._closed = True
            socket.close()
            raise

    def _send(self, payload):
        self._socket.send(json.dumps(payload, separators=(",", ":")))

    def _receive(self, *, timeout=1, deadline=None):
        if deadline is not None:
            timeout = min(timeout, max(0, deadline - monotonic()))
            if timeout <= 0:
                raise TimeoutError("Home Assistant handshake deadline exceeded")
        frame = self._socket.recv(timeout=timeout)
        if type(frame) is not str:
            LOG.debug("[HomeAssistant] incoming frame rejected: stage=frame_type")
            raise Rejected(413)
        if len(frame) > 2048:
            LOG.debug("[HomeAssistant] incoming frame rejected: stage=frame_size")
            raise Rejected(413)
        try:
            raw = frame.encode("utf-8")
        except UnicodeError:
            LOG.debug("[HomeAssistant] incoming frame rejected: stage=utf8")
            raise Rejected(400) from None
        try:
            parsed = load_object(raw)
        except Rejected as exc:
            LOG.debug("[HomeAssistant] incoming frame rejected: stage=json status=%s", exc.status)
            raise
        if parsed.get("type") == "event":
            event = parsed.get("event")
            event_type = event.get("event_type") if type(event) is dict else None
            LOG.debug("[HomeAssistant] incoming event source=%s event_type=%s",
                      self._source_name, _log_atom(event_type))
        return parsed, raw

    def _expect_result(self, message_id, deadline):
        for _ in range(17):
            response, raw = self._receive(deadline=deadline)
            if response.get("type") == "event":
                if self._matches_frame(response) and len(self._pending) < 16:
                    self._pending.append(raw)
                continue
            if (response.get("type") == "result" and type(response.get("id")) is int
                    and response["id"] == message_id and response.get("success") is True):
                return
            break
        raise Rejected(403)

    def _matches_frame(self, frame):
        if frame.get("type") != "event":
            return False
        event = frame.get("event")
        event_type = event.get("event_type") if type(event) is dict else None
        has_subscription = (type(frame.get("id")) is int
                            and frame["id"] in self._subscriptions)
        expected = self._subscriptions.get(frame.get("id")) if has_subscription else None
        subscription_match = has_subscription and (expected is None or expected == event_type)
        allowed = self._allowlist.matches(event_type)
        matched = type(event) is dict and subscription_match and allowed
        if LOG.isEnabledFor(logging.DEBUG):
            LOG.debug("[HomeAssistant] event filter result source=%s event_type=%s matched=%s",
                      self._source_name, _log_atom(event_type), matched)
        if has_subscription and type(event) is not dict:
            raise Rejected(400)
        return matched

    def read(self):
        if self._closed:
            return None
        if self._pending:
            return self._pending.popleft()
        try:
            frame, raw = self._receive()
        except TimeoutError:
            return None
        return raw if self._matches_frame(frame) else None

    def close(self):
        if self._closed:
            return
        self._closed = True
        try:
            requests = {len(self._subscriptions) + offset: subscription
                        for offset, subscription in enumerate(self._subscriptions, start=1)}
            waiting = set(requests)
            for message_id, subscription in requests.items():
                self._send({"id": message_id, "type": "unsubscribe_events", "subscription": subscription})
            deadline = monotonic() + 2
            while waiting and monotonic() < deadline:
                try:
                    result, _ = self._receive(timeout=min(0.25, deadline - monotonic()))
                except TimeoutError:
                    break
                message_id = result.get("id")
                if (result.get("type") == "result" and type(message_id) is int
                        and message_id in waiting):
                    if result.get("success") is not True:
                        break
                    waiting.remove(message_id)
        except (OSError, EOFError, Rejected):
            pass
        finally:
            self._socket.close()


class HomeAssistantSource:
    """Decode allowlisted HA events or the legacy exact entity selection."""

    def __init__(self, entity_ids=(), *, allowlist=None):
        self._entity_ids = frozenset(entity_ids)
        self._allowlist = allowlist

    def decode(self, raw):
        frame = load_object(raw)
        if frame.get("type") != "event" or type(frame.get("event")) is not dict:
            raise Rejected(400)
        event = frame["event"]
        event_type = event.get("event_type")
        if self._allowlist is None:
            if event_type != "state_changed":
                return None
        elif not self._allowlist.matches(event_type):
            return None
        data = event.get("data")
        if type(data) is not dict:
            raise Rejected(400)
        if self._allowlist is None:
            if type(data.get("entity_id")) is not str:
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
        return SourceRecord("ha.state_changed" if event_type == "state_changed" else "ha.event", hashlib.sha256(canonical).hexdigest(),
                            occurred.isoformat().replace("+00:00", "Z"), event)
