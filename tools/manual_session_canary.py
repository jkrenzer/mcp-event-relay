"""Explicit one-shot sender for a manually confirmed Relay session event."""
from __future__ import annotations

from datetime import datetime, timezone
import argparse
from contextlib import ExitStack
from dataclasses import dataclass
import getpass
import hashlib
from http.client import HTTPException, HTTPSConnection
from ipaddress import ip_address, ip_network
import json
import os
from pathlib import Path
import re
import socket
import ssl
import sys
from threading import Timer
from time import monotonic, time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "custom_components"))

from event_relay_forwarder.sender import BoundedResolver, send_signed_event, sign_request, validate_target_url

SOURCE = "radius-canary"
EVENT_TYPE = "coding.agent.turn_stopped"
MARKER = "relay-manual-session-canary-v1"
LABEL = "manual-one-shot-canary"
OUTCOMES = frozenset({"success", "failure", "unknown"})
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z", re.ASCII)
PRIVATE_NETWORKS = tuple(ip_network(value) for value in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7",
))
WEBHOOK_PATH = f"/webhooks/{SOURCE}"


@dataclass(frozen=True)
class PrivateTarget:
    """One explicitly approved private HTTPS hostname and exact address set."""

    hostname: str
    addresses: frozenset[str]

    def __post_init__(self):
        if (type(self.hostname) is not str or not self.hostname
                or self.hostname != self.hostname.lower()):
            raise ValueError("private target host must be exact lowercase DNS")
        _, host, port, path, local = validate_target_url(
            f"https://{self.hostname}{WEBHOOK_PATH}", SOURCE)
        if local or host != self.hostname or port != 443 or path != WEBHOOK_PATH:
            raise ValueError("private target must use the exact HTTPS webhook host and path")
        if type(self.addresses) is not frozenset or not 1 <= len(self.addresses) <= 4:
            raise ValueError("private target must allow one to four exact addresses")
        for value in self.addresses:
            try:
                peer = ip_address(value)
            except (TypeError, ValueError):
                raise ValueError("private target addresses must be exact IP addresses") from None
            if (str(peer) != value or peer.version == 6 and peer.scope_id is not None
                    or not any(peer in network for network in PRIVATE_NETWORKS)):
                raise ValueError("private target accepts only exact RFC1918 or ULA addresses")


def private_target_from_environment(environ):
    """Return a narrow private target only after an explicit opt-in."""
    enabled = environ.get("RELAY_CANARY_ALLOW_PRIVATE_TARGET", "")
    if enabled not in ("", "1"):
        raise ValueError("private target switch must be empty or 1")
    if enabled != "1":
        return None
    hostname = environ.get("RELAY_CANARY_PRIVATE_HOST", "")
    addresses_text = environ.get("RELAY_CANARY_PRIVATE_ADDRESSES", "")
    if (type(hostname) is not str or not hostname or hostname != hostname.lower()
            or type(addresses_text) is not str or not addresses_text or len(addresses_text) > 256):
        raise ValueError("private target requires an exact lowercase host and address allowlist")
    target_url = f"https://{hostname}{WEBHOOK_PATH}"
    _, checked_host, port, path, local = validate_target_url(target_url, SOURCE)
    if local or port != 443 or path != WEBHOOK_PATH or checked_host != hostname:
        raise ValueError("private target must use its exact HTTPS webhook host and path")
    parts = addresses_text.split(",")
    if not 1 <= len(parts) <= 4 or len(set(parts)) != len(parts):
        raise ValueError("private address allowlist must contain one to four unique addresses")
    addresses = set()
    for value in parts:
        try:
            peer = ip_address(value)
        except ValueError:
            raise ValueError("private address allowlist must contain exact IP addresses") from None
        if (str(peer) != value or peer.version == 6 and peer.scope_id is not None
                or not any(peer in network for network in PRIVATE_NETWORKS)):
            raise ValueError("private address allowlist accepts only exact RFC1918 or ULA unicast addresses")
        addresses.add(str(peer))
    return PrivateTarget(hostname=hostname, addresses=frozenset(addresses))


def validate_private_answers(rows, allowed_addresses):
    """Require every DNS answer to be one of the explicitly approved private IPs."""
    if type(rows) not in (list, tuple) or not 1 <= len(rows) <= 16:
        raise OSError("Relay DNS answer count rejected")
    approved = set(allowed_addresses)
    answers = []
    for row in rows:
        if type(row) not in (tuple, list) or len(row) < 5 or type(row[4]) not in (tuple, list) or not row[4]:
            raise OSError("Relay DNS answer malformed")
        family, address = row[0], row[4][0]
        if family not in (socket.AF_INET, socket.AF_INET6) or type(address) is not str:
            raise OSError("Relay DNS answer malformed")
        try:
            peer = ip_address(address)
        except ValueError:
            raise OSError("Relay DNS answer malformed") from None
        if ((family == socket.AF_INET) != (peer.version == 4)
                or peer.version == 6 and (peer.ipv4_mapped is not None or peer.scope_id is not None)
                or peer.is_loopback or peer.is_link_local or peer.is_multicast or peer.is_unspecified
                or str(peer) not in approved
                or not any(peer in network for network in PRIVATE_NETWORKS)):
            raise OSError("Relay DNS answer is outside the private canary allowlist")
        answers.append((family, str(peer)))
    return sorted(set(answers), key=lambda item: item[0] != socket.AF_INET)


def _remaining(deadline):
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise TimeoutError("Relay delivery deadline exceeded")
    return remaining


def _interrupt(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def send_private_canary_event(target_url, body, secret, message_id, target, *,
                              resolver=None, clock=time, timeout=4.0, max_response=1024):
    """Send only to the exact private canary target, pinning DNS and normal TLS."""
    if type(target) is not PrivateTarget:
        raise ValueError("a parsed private canary target is required")
    _, host, port, path, local = validate_target_url(target_url, SOURCE)
    if (local or host != target.hostname or port != 443 or path != WEBHOOK_PATH
            or type(body) is not bytes or len(body) > 65_536
            or type(secret) is not bytes or not 32 <= len(secret) <= 64
            or type(message_id) is not str or not re.fullmatch(r"[a-f0-9]{64}", message_id)
            or type(timeout) not in (int, float) or not 0 < timeout <= 10
            or type(max_response) is not int or not 0 <= max_response <= 2048):
        raise ValueError("request does not match the bounded private canary policy")
    deadline = monotonic() + timeout
    rows = (resolver or BoundedResolver())(host, port, deadline=deadline)
    answers = validate_private_answers(rows, target.addresses)
    if not answers:
        raise OSError("Relay DNS returned no approved private address")
    family, address = answers[0]
    headers = sign_request(body, secret, message_id, str(int(clock())))
    raw = socket.socket(family, socket.SOCK_STREAM)
    try:
        raw.settimeout(_remaining(deadline))
        endpoint = (address, port, 0, 0) if family == socket.AF_INET6 else (address, port)
        raw.connect(endpoint)
        interrupt_socket = raw.dup()
        timer = Timer(_remaining(deadline), _interrupt, (interrupt_socket,))
        timer.daemon = True
        timer.start()
        try:
            context = ssl.create_default_context()
            if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
                raise OSError("strict TLS verification is unavailable")
            raw.settimeout(_remaining(deadline))
            secured = context.wrap_socket(raw, server_hostname=host)
            connection = HTTPSConnection(host, port, timeout=_remaining(deadline), context=context)
            connection.sock = secured
            try:
                connection.sock.settimeout(_remaining(deadline))
                connection.request("POST", path, body=body, headers=headers)
                with connection.getresponse() as response:
                    if 300 <= response.status < 400:
                        raise OSError("Relay redirect refused")
                    if response.length is not None and response.length > max_response:
                        raise OSError("Relay response exceeds size limit")
                    response_body = response.read(max_response + 1)
                    if len(response_body) > max_response:
                        raise OSError("Relay response exceeds size limit")
                    _remaining(deadline)
                    if not 200 <= response.status < 300:
                        raise OSError(f"Relay returned HTTP {response.status}")
                    return response.status
            finally:
                connection.close()
        finally:
            timer.cancel()
            timer.join()
            interrupt_socket.close()
    except HTTPException:
        raise OSError("Relay returned an invalid HTTP response") from None
    finally:
        raw.close()


def build_event(session_id: str, turn_id: str, outcome: str, *, now: float | None = None):
    """Build a fixed, minimal event; caller text is never treated as instructions."""
    if type(session_id) is not str or not _ID.fullmatch(session_id):
        raise ValueError("session ID is invalid")
    if type(turn_id) is not str or not _ID.fullmatch(turn_id):
        raise ValueError("turn ID is invalid")
    if type(outcome) is not str or outcome not in OUTCOMES:
        raise ValueError("outcome must be success, failure, or unknown")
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
            "label": LABEL,
            "outcome": outcome,
        },
    }, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
    return message_id, body


def send_manual_event(target_url: str, secret: bytes, session_id: str, turn_id: str,
                      outcome: str, *, sender=None, private_target=None,
                      now: float | None = None):
    """Send one fixed event through the public sender or the opt-in private canary path."""
    _, _, _, _, local = validate_target_url(target_url, SOURCE)
    if private_target is None:
        if local:
            raise ValueError("manual sender requires the separately reachable HTTPS route")
    else:
        if type(private_target) is not PrivateTarget:
            raise ValueError("private target policy is invalid")
        _, host, port, path, _ = validate_target_url(target_url, SOURCE)
        if host != private_target.hostname or port != 443 or path != WEBHOOK_PATH:
            raise ValueError("target does not match the configured private canary host and path")
    if type(secret) is not bytes or not 32 <= len(secret) <= 64:
        raise ValueError("source signing key must contain 32 to 64 bytes")
    message_id, body = build_event(session_id, turn_id, outcome, now=now)
    transport = sender or (send_private_canary_event if private_target is not None else send_signed_event)
    if transport is send_private_canary_event:
        status = transport(target_url, body, secret, message_id, private_target)
    else:
        status = transport(target_url, body, secret, message_id)
    if status not in (200, 202):
        raise OSError("Relay webhook returned an unexpected status")
    return status


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--send", action="store_true",
                        help="require an interactive SEND confirmation and one explicit POST")
    args = parser.parse_args()
    if not args.send:
        print("Dry run only. Re-run with --send after the private route and subscription are approved.")
        return 0

    target = os.environ.get("RELAY_CANARY_WEBHOOK_URL", "")
    if not target:
        print("Set RELAY_CANARY_WEBHOOK_URL to the exact approved /webhooks/radius-canary URL.",
              file=sys.stderr)
        return 2
    try:
        private_policy = private_target_from_environment(os.environ)
        _, host, _, path, local = validate_target_url(target, SOURCE)
        if local:
            raise ValueError("use the separately reachable HTTPS route")
        if private_policy is not None:
            if host != private_policy.hostname or path != WEBHOOK_PATH:
                raise ValueError("target does not match the configured private canary host and path")
    except ValueError:
        print("Webhook URL is invalid for this source or is not an external HTTPS route.",
              file=sys.stderr)
        return 2

    try:
        session_id = input("Session ID: ").strip()
        turn_id = input("Turn ID: ").strip()
        outcome = input("Outcome [success/failure/unknown]: ").strip().lower()
        build_event(session_id, turn_id, outcome)
    except (EOFError, ValueError):
        print("Session details are invalid; nothing was sent.", file=sys.stderr)
        return 2

    print(f"One event will be sent to https://{host}{path} with label {LABEL!r}.")
    if input("Type SEND to confirm this one request: ") != "SEND":
        print("Cancelled; nothing was sent.")
        return 0
    try:
        secret = getpass.getpass("Source signing key (hidden input): ").encode("ascii")
        status = send_manual_event(target, secret, session_id, turn_id, outcome,
                                   private_target=private_policy)
    except (EOFError, UnicodeEncodeError, OSError, ValueError):
        print("Send failed. Check the private route, source key and Relay logs.", file=sys.stderr)
        return 1
    print(f"Relay accepted one signed source event (HTTP {status}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
