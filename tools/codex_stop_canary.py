"""Opt-in Codex Stop hook for the isolated signed webhook canary."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
from time import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "custom_components"))

from event_relay_forwarder.sender import send_signed_event, validate_target_url

SOURCE = "radius-canary"
EVENT_TYPE = "coding.agent.turn_stopped"
MARKER = "relay-stop-canary-v1"
MAX_HOOK_INPUT = 8192
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z", re.ASCII)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate hook input field")
        result[key] = value
    return result


def build_event(raw: bytes, *, now: float | None = None):
    """Return a minimal signed-source event; never inspect transcript content."""
    if type(raw) is not bytes or len(raw) > MAX_HOOK_INPUT:
        raise ValueError("hook input size rejected")
    try:
        hook = json.loads(raw, object_pairs_hook=_unique_object)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError):
        raise ValueError("hook input is invalid") from None
    if type(hook) is not dict or hook.get("hook_event_name") != "Stop":
        return None
    active = hook.get("stop_hook_active")
    if type(active) is not bool:
        raise ValueError("Stop hook flag is invalid")
    if active:
        return None
    session_id, turn_id = hook.get("session_id"), hook.get("turn_id")
    if (type(session_id) is not str or not _ID.fullmatch(session_id)
            or type(turn_id) is not str or not _ID.fullmatch(turn_id)):
        raise ValueError("Codex session or turn identifier is invalid")
    timestamp = datetime.fromtimestamp(time() if now is None else now, timezone.utc)
    timestamp_text = timestamp.isoformat(timespec="seconds").replace("+00:00", "Z")
    identity = json.dumps([SOURCE, session_id, turn_id, MARKER], separators=(",", ":"))
    message_id = hashlib.sha256(identity.encode("ascii")).hexdigest()
    body = json.dumps({
        "type": EVENT_TYPE,
        "timestamp": timestamp_text,
        "payload": {
            "marker": MARKER,
            "session_id": session_id,
            "turn_id": turn_id,
            "outcome": "unknown",
        },
    }, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
    return message_id, body


def _read_secret_file(value: str) -> bytes:
    if type(value) is not str or not value:
        raise ValueError("signing key file is not configured")
    path = Path(value)
    if not path.is_absolute() or path.is_symlink():
        raise ValueError("signing key file path is invalid")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError:
        raise ValueError("signing key file cannot be read") from None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size > 64:
            raise ValueError("signing key file is not a bounded regular file")
        if os.name != "nt" and info.st_mode & 0o077:
            raise ValueError("signing key file permissions are too broad")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            secret = stream.read(65)
    finally:
        os.close(descriptor)
    if len(secret) > 64:
        raise ValueError("signing key file exceeds size limit")
    if not 32 <= len(secret) <= 64:
        raise ValueError("signing key file has an invalid length")
    return secret


def send_from_hook(raw: bytes, *, environ=None, sender=send_signed_event, clock=time):
    """Send only after explicit opt-in; dependency injection supports offline tests."""
    env = os.environ if environ is None else environ
    if env.get("RELAY_CODEX_STOP_CANARY_ENABLED") != "1":
        return None
    target = env.get("RELAY_CODEX_STOP_CANARY_WEBHOOK_URL", "")
    _, _, _, _, local = validate_target_url(target, SOURCE)
    if local:
        raise ValueError("Codex sender requires the reviewed HTTPS private canary route")
    event = build_event(raw, now=clock())
    if event is None:
        return None
    message_id, body = event
    secret = _read_secret_file(env.get("RELAY_CODEX_STOP_CANARY_SECRET_FILE", ""))
    status = sender(target, body, secret, message_id)
    if status not in (200, 202):
        raise OSError("Relay webhook returned an unexpected status")
    return status


def main() -> int:
    try:
        raw = sys.stdin.buffer.read(MAX_HOOK_INPUT + 1)
        send_from_hook(raw)
    except (OSError, ValueError, OverflowError):
        print("[Relay canary] Stop event was not sent; check the bounded hook configuration.",
              file=sys.stderr)
    # Codex Stop handlers expect JSON output; never return content to the model.
    print('{"continue":true}')
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
