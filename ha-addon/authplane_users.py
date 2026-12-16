"""Provision YAML-managed local users through AuthPlane's private Admin API."""
from hashlib import sha256
from hmac import digest
from http.client import HTTPConnection, HTTPException
import json
import os
import re
import secrets
from tempfile import NamedTemporaryFile
from time import monotonic, sleep

from event_relay.core import valid_owner


class UserSyncError(ValueError):
    """Operator-facing user provisioning failure without response bodies."""


def admin_request(key, method, path, body=None):
    connection = HTTPConnection("127.0.0.1", 9001, timeout=2)
    try:
        connection.request(method, "/admin/users" + path, json.dumps(body) if body is not None else None,
                           {"Authorization": "Bearer " + key, "Content-Type": "application/json"})
        with connection.getresponse() as response:
            data = response.read(262_145)
            if response.status not in (200, 201, 204) or len(data) > 262_144:
                raise UserSyncError(f"AuthPlane user provisioning returned HTTP {response.status}")
            return json.loads(data) if data else None
    finally:
        connection.close()


def sync_users(path, users, key):
    """Persist ownership before creating accounts and recover interrupted creates by marker."""
    if path.is_symlink() or path.exists() and path.stat().st_mode & 0o077:
        raise UserSyncError("invalid private AuthPlane user state")
    records = json.loads(path.read_text()) if path.exists() else {}
    if not records and not users:
        return {}, set()
    if len(records.keys() | users.keys()) > 64:
        raise UserSyncError("too many managed AuthPlane user names")

    def save():
        with NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as stream:
            temporary = stream.name
            json.dump(records, stream)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.replace(temporary, path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def call(method, route="", body=None):
        return admin_request(key, method, route, body)

    deadline = monotonic() + 8
    while True:
        try:
            accounts = call("GET")
            break
        except (ConnectionRefusedError, HTTPException) as exc:
            if monotonic() >= deadline:
                raise UserSyncError("AuthPlane Admin API did not become ready") from exc
            sleep(0.15)
    subjects, retired_subjects = {}, {}
    by_id = {user["id"]: user for user in accounts}

    def checked(account, marker):
        if (account.get("name") != marker or account.get("role") != "user"
                or account.get("provider") != "local" or not valid_owner(account.get("id"))):
            raise UserSyncError("AuthPlane account ownership mismatch")
        return account

    def disable(account):
        route = "/" + account["id"]
        if account["status"] != "disabled":
            call("PATCH", route + "/disable")
            account["status"] = "disabled"
        call("DELETE", route + "/tokens")

    for name in sorted(records.keys() | users.keys()):
        entry = users.get(name)
        record = records.setdefault(name, {})
        old_id = record.get("id")
        old = checked(by_id[old_id], record["marker"]) if old_id else None
        retired_subjects[name] = {old_id} if old_id else set()
        if not entry or not entry["enabled"]:
            if old:
                disable(old)
            if record.get("pending"):
                for account in accounts:
                    if account["name"] == record["pending"]["marker"]:
                        disable(checked(account, record["pending"]["marker"]))
            continue

        password = entry["password"]
        fingerprint = digest(key.encode(), b"relay-managed-password\0" + password, sha256).hex()
        if not old or fingerprint != record["fingerprint"] or record.get("pending"):
            pending = record.get("pending")
            if pending is None:
                pending = {"marker": "relay-" + secrets.token_hex(16),
                           "fingerprint": fingerprint, "email": entry["email"]}
                record["pending"] = pending
                save()
            if pending["fingerprint"] != fingerprint or pending["email"] != entry["email"]:
                raise UserSyncError("restore the interrupted YAML credentials and retry before changing them")
            replacement = next((account for account in accounts if account["name"] == pending["marker"]), None)
            if old:
                disable(old)
                archived_email = record["marker"] + "@retired.invalid"
                if old["email"] != archived_email:
                    call("PATCH", "/" + old_id, {"email": archived_email})
            if replacement is None:
                replacement = call("POST", body={"email": entry["email"], "name": pending["marker"],
                                                "password": password.decode("utf-8"), "role": "user"})
            current = checked(replacement, pending["marker"])
            if current["email"] != entry["email"]:
                raise UserSyncError("AuthPlane returned an unexpected managed account email")
            records[name] = {"id": current["id"], "marker": pending["marker"], "fingerprint": fingerprint}
            save()
        else:
            current = old
            if current["email"] != entry["email"]:
                call("PATCH", "/" + current["id"], {"email": entry["email"]})
                call("DELETE", "/" + current["id"] + "/tokens")
        if current["status"] == "disabled":
            call("PATCH", "/" + current["id"] + "/enable")
        subjects[name] = current["id"]
    blocked = set().union(*retired_subjects.values()) - set(subjects.values())
    return subjects, blocked
