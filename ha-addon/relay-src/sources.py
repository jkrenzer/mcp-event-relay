"""Bounded local adapters. Callers supply transports; no adapter starts itself."""
from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import logging
import math
import re
import sqlite3
from typing import Protocol

from .core import NAME, Rejected, valid_owner

LOG = logging.getLogger("relay")
SECRET_PARTS = {"authorization", "password", "passwd", "secret", "token", "cookie",
                "credential", "credentials", "apikey", "privatekey"}
MAX_SOURCE_SEEN = 128
MAX_WEBHOOK_REPLAY = 4096


def valid_id(value):
    return type(value) is str and NAME.fullmatch(value) is not None


def redact(value, depth=0):
    if depth > 6:
        raise Rejected(400)
    if type(value) is dict:
        if len(value) > 24:
            raise Rejected(400)
        cleaned = {}
        for key, item in value.items():
            if not valid_id(key):
                raise Rejected(400)
            parts = re.split("[_.-]+", re.sub(r"([a-z])([A-Z])", r"\1_\2", key).lower())
            compact = "".join(parts)
            if (SECRET_PARTS.intersection(parts) or compact in SECRET_PARTS
                    or compact.endswith(("apikey", "privatekey", "clientsecret"))):
                continue
            cleaned[key] = redact(item, depth + 1)
        return cleaned
    if type(value) is list and len(value) <= 24:
        return [redact(item, depth + 1) for item in value]
    if type(value) is str and len(value) <= 512:
        try:
            value.encode("utf-8")
        except UnicodeError:
            raise Rejected(400) from None
        return value
    if value is None or type(value) is bool or (type(value) is int and abs(value) <= 2**53 - 1):
        return value
    if type(value) is float and math.isfinite(value):
        return value
    raise Rejected(400)


@dataclass(frozen=True)
class SourceRecord:
    kind: str
    native_id: str
    timestamp: str
    data: dict


def envelope(owner, source, record):
    """Construct a sanitized producer envelope."""
    if not valid_owner(owner) or not all(valid_id(value) for value in (source, record.kind, record.native_id)):
        raise Rejected(400)
    timestamp = record.timestamp
    if type(timestamp) is not str or not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z", timestamp):
        raise Rejected(400)
    try:
        datetime.fromisoformat(timestamp)
    except ValueError:
        raise Rejected(400) from None
    if type(record.data) is not dict:
        raise Rejected(400)
    identity = json.dumps([owner, source, record.kind, record.native_id], separators=(",", ":"))
    result = {
        "version": 1, "id": hashlib.sha256(identity.encode()).hexdigest(),
        "source": source, "type": record.kind, "timestamp": timestamp,
        "producer": {"id": record.native_id, "payload": redact(record.data)},
    }
    body = json.dumps(result, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    if len(body) > 1536:
        raise Rejected(413)
    return result, body


class Source(Protocol):
    def decode(self, raw: bytes) -> SourceRecord | None: ...


class SourceRegistry:
    """Explicit owner-bound registration. One worker owns the registry."""

    def __init__(self, path=":memory:", *, max_webhook_replay=MAX_WEBHOOK_REPLAY):
        if type(max_webhook_replay) is not int or not 1 <= max_webhook_replay <= MAX_WEBHOOK_REPLAY:
            raise ValueError("invalid webhook replay capacity")
        self._max_webhook_replay = max_webhook_replay
        self._sources = {}
        self._db = sqlite3.connect(path)
        self._db.execute("CREATE TABLE IF NOT EXISTS source_seen "
                         "(id TEXT PRIMARY KEY, digest BLOB NOT NULL)")
        self._db.execute("CREATE TABLE IF NOT EXISTS webhook_seen "
                         "(id TEXT PRIMARY KEY, digest BLOB NOT NULL, expires_at INTEGER NOT NULL)")

    def close(self):
        self._db.close()

    def register(self, owner, name, adapter: Source):
        if (not valid_owner(owner) or not valid_id(name) or (owner, name) in self._sources
                or len(self._sources) >= 16):
            raise ValueError("invalid or duplicate source")
        self._sources[owner, name] = adapter

    def owner_source(self, principal, name):
        source = self._sources.get((principal.owner, name))
        if source is None or name not in principal.sources:
            raise Rejected(404)
        return source

    def _accept(self, owner, source, record, deliver, *, replay_id=None,
                replay_digest=None, replay_expires=None, now=None):
        if (owner, source) not in self._sources:
            raise Rejected(404)
        result, body = envelope(owner, source, record)
        event_id = result["id"]
        fingerprint = hashlib.sha256(body).digest()
        replay_fingerprint = None
        if replay_id is not None:
            if (not valid_id(replay_id) or type(replay_digest) is not bytes
                    or len(replay_digest) != 32 or type(replay_expires) is not int
                    or type(now) is not int):
                raise Rejected(400)
            replay_fingerprint = replay_digest
            with self._db:
                self._db.execute("DELETE FROM webhook_seen WHERE expires_at<=?", (now,))
            scoped_identity = "v2:" + hashlib.sha256(json.dumps(
                [owner, source, replay_id], separators=(",", ":"), ensure_ascii=True,
            ).encode("ascii")).hexdigest()
            # Old releases keyed receipts by message ID alone. Continue checking
            # that legacy key during its expiry window so an upgrade cannot
            # make a still-valid signed request replayable.
            for candidate in dict.fromkeys((scoped_identity, replay_id)):
                replay_previous = self._db.execute(
                    "SELECT digest FROM webhook_seen WHERE id=?", (candidate,)
                ).fetchone()
                if replay_previous is not None:
                    if replay_previous[0] != replay_fingerprint:
                        raise Rejected(409)
                    return 200
            count = self._db.execute("SELECT count(*) FROM webhook_seen").fetchone()[0]
            if count >= self._max_webhook_replay:
                raise Rejected(503)

        def remember_replay():
            if replay_id is not None:
                self._db.execute(
                    "INSERT INTO webhook_seen VALUES (?,?,?)",
                    (scoped_identity, replay_fingerprint, replay_expires),
                )

        previous = self._db.execute("SELECT digest FROM source_seen WHERE id=?", (event_id,)).fetchone()
        if previous is not None:
            if previous[0] != fingerprint:
                raise Rejected(409)
            if replay_id is not None:
                with self._db:
                    remember_replay()
            LOG.debug("[Source] event duplicate suppressed: source=%s type=%s",
                      source, record.kind)
            return 200
        deliver(result)
        with self._db:
            count = self._db.execute("SELECT count(*) FROM source_seen").fetchone()[0]
            if count >= MAX_SOURCE_SEEN:
                self._db.execute(
                    "DELETE FROM source_seen WHERE rowid IN "
                    "(SELECT rowid FROM source_seen ORDER BY rowid LIMIT ?)",
                    (count - MAX_SOURCE_SEEN + 1,),
                )
            self._db.execute("INSERT INTO source_seen VALUES (?,?)", (event_id, fingerprint))
            remember_replay()
        LOG.debug("[Source] event accepted: source=%s type=%s", source, record.kind)
        return 202

    def ingest(self, owner, name, raw, deliver):
        adapter = self._sources.get((owner, name))
        if adapter is None:
            raise Rejected(404)
        record = adapter.decode(raw)
        if record is None:
            return 204
        return self._accept(owner, name, record, deliver)


class Feed:
    """Non-looping reconnect/backoff for an injected source subscription."""

    def __init__(self, connect):
        self._connect = connect
        self._connection = None
        self._failures = 0
        self._due = 0
        self._pending = None

    def step(self, now, accept):
        if now < self._due:
            return False
        if self._pending is not None:
            try:
                accept(self._pending)
            except OSError:
                self._failures = min(self._failures + 1, 6)
                self._due = now + min(30, 2 ** (self._failures - 1))
                return True
            self._pending = None
            self._failures = 0
            self._due = 0
            return False
        try:
            if self._connection is None:
                self._connection = self._connect()
            raw = self._connection.read()
        except (OSError, EOFError):
            self.close()
            self._failures = min(self._failures + 1, 6)
            self._due = now + min(30, 2 ** (self._failures - 1))
            return False
        except Rejected:
            self.close()
            self._failures = min(self._failures + 1, 6)
            self._due = now + min(30, 2 ** (self._failures - 1))
            return True
        self._failures = 0
        if raw is not None:
            try:
                accept(raw)
                acknowledge = getattr(self._connection, "acknowledge", None)
                if acknowledge is not None:
                    acknowledge()
            except OSError:
                acknowledge = getattr(self._connection, "acknowledge", None)
                if acknowledge is not None:
                    # Acknowledged transports cannot safely replay through
                    # this feed after local delivery or ack failure. Closing
                    # lets the source redeliver according to its protocol.
                    self.close()
                    raise
                # HA has no event acknowledgement/replay. Retain one bounded
                # frame and retry its delivery before reading another event.
                self._pending = raw
                self._failures = 1
                self._due = now + 1
                return True
            except Exception:
                self.close()
                raise
        return False

    def close(self):
        connection, self._connection = self._connection, None
        if connection is not None:
            try:
                connection.close()
            except OSError:
                pass
