"""Reconcile Relay-owned public OAuth clients through AuthPlane's loopback API."""
import json
import os
import re
import secrets
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.parse import urlsplit


class ClientSyncError(ValueError):
    """Safe operator-facing OAuth client reconciliation error."""


def _private_mode(path):
    # Windows does not expose POSIX permission bits; the shipped App runs Linux.
    return os.name != "posix" or not path.stat().st_mode & 0o077


def _client_name(name):
    return f"Event Relay managed - {name}"


def _owned_name(name, display_name):
    return type(display_name) is str and re.fullmatch(
        r"Event Relay managed - " + re.escape(name) + r" \[relay-[a-f0-9]{32}\]", display_name or ""
    ) is not None


def _read_state(path):
    if path.is_symlink():
        raise ClientSyncError("invalid private OAuth client state")
    if not path.exists():
        return {"schema_version": 1, "clients": {}}
    try:
        if not path.is_file() or not _private_mode(path) or path.stat().st_size > 65_536:
            raise ValueError("unsafe file")
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError):
        raise ClientSyncError("invalid private OAuth client state") from None
    if (type(state) is not dict or set(state) != {"schema_version", "clients"}
            or state["schema_version"] != 1 or type(state["clients"]) is not dict
            or len(state["clients"]) > 32):
        raise ClientSyncError("invalid private OAuth client state")
    for name, record in state["clients"].items():
        if (type(name) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", name)
                or type(record) is not dict or set(record) not in (
                    {"pending", "client_name"}, {"pending", "client_name", "redirect_uris"},
                    {"client_id", "client_name"})
                or ("client_id" in record and record["client_name"] not in
                    (_client_name(name),) and not _owned_name(name, record["client_name"]))
                or ("pending" in record and ("redirect_uris" not in record
                                               or not _owned_name(name, record["client_name"])))
                or ("pending" in record and record["pending"] is not True)
                or ("redirect_uris" in record and (type(record["redirect_uris"]) is not list
                                                    or len(record["redirect_uris"]) > 8
                                                    or any(type(uri) is not str for uri in record["redirect_uris"])))
                or ("client_id" in record and (type(record["client_id"]) is not str
                                                 or not re.fullmatch(r"[A-Za-z0-9._-]{8,256}", record["client_id"])) )):
            raise ClientSyncError("invalid private OAuth client state")
    return state


def _save_state(path, state):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.parent.is_symlink() or not _private_mode(path.parent):
        raise ClientSyncError("OAuth client state folder must be private")
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        os.chmod(temporary, 0o600)
        json.dump(state, stream, sort_keys=True, separators=(",", ":"))
        stream.flush()
        os.fsync(stream.fileno())
    try:
        os.replace(temporary, path)
        os.chmod(path, 0o600)
    finally:
        if temporary.exists():
            temporary.unlink()


def _client_list(request):
    clients = []
    for offset in range(0, 1000, 100):
        result = request("GET", f"/admin/clients?limit=100&offset={offset}")
        page = result if type(result) is list else result.get("clients") if type(result) is dict else None
        if type(page) is not list or len(page) > 100 or any(type(item) is not dict for item in page):
            raise ClientSyncError("AuthPlane returned an invalid OAuth client list")
        clients.extend(page)
        if len(page) < 100:
            break
    else:
        raise ClientSyncError("AuthPlane client list is too large to safely resolve a pending registration")
    ids = [client.get("id") for client in clients]
    if any(type(client_id) is not str for client_id in ids) or len(set(ids)) != len(ids):
        raise ClientSyncError("AuthPlane returned duplicate or invalid OAuth client IDs")
    return clients


def _verify_owned(client, client_id, display_name):
    if (type(client) is not dict or client.get("id") != client_id
            or client.get("name") != display_name or client.get("registration_source") != "admin"
            or client.get("token_endpoint_auth_method") != "none"
            or client.get("grant_types") != ["authorization_code"]
            or client.get("response_types") != ["code"]
            or client.get("scope") != "relay:events" or client.get("agent") is not False):
        raise ClientSyncError("managed OAuth client ownership or security settings changed; review AuthPlane")


def validate_entries(entries):
    if type(entries) is not list or len(entries) > 16 or any(type(entry) is not dict for entry in entries):
        raise ClientSyncError("OAuth clients: configure at most 16 client entries")
    names = set()
    for entry in entries:
        name, enabled, remove = entry.get("name"), entry.get("enabled"), entry.get("remove")
        uris = entry.get("redirect_uris")
        if (entry.keys() - {"name", "enabled", "remove", "redirect_uris"}
                or type(name) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", name)
                or name in names or type(enabled) is not bool or type(remove) is not bool
                or type(uris) is not list or len(uris) > 8
                or any(type(uri) is not str or len(uri) > 512 or not uri.isascii()
                       or not re.fullmatch(r"https://[a-z0-9.-]+(?::443)?/[A-Za-z0-9._~/-]+", uri)
                       or any(segment in ("", ".", "..") for segment in urlsplit(uri).path[1:].split("/"))
                       or urlsplit(uri).hostname is None or urlsplit(uri).port not in (None, 443)
                       for uri in uris)
                or len(set(uris)) != len(uris)
                or enabled and (remove or not uris)
                or remove and (enabled or uris)):
            raise ClientSyncError(
                "OAuth clients: use a unique name, exact HTTPS redirects, an enabled switch, "
                "and remove only when disabled with no redirects"
            )
        names.add(name)


def sync_clients(path, entries, request):
    """Apply explicit YAML create/update/suspend/remove operations.

    Omitted names are preserved. Removal requires an explicit `remove: true`
    entry; deletion uses the provider's non-forced DELETE operation.
    """
    state = _read_state(Path(path))
    records = state["clients"]
    validate_entries(entries)
    for entry in entries:
        name, enabled, remove = entry["name"], entry["enabled"], entry["remove"]
        uris = entry["redirect_uris"]

        record = records.get(name)
        if record is None and not enabled:
            if remove:
                continue
            continue
        if record is None:
            if not enabled:
                continue
            display_name = _client_name(name) + " [relay-" + secrets.token_hex(16) + "]"
            clients = _client_list(request)
            if any(client.get("name") == display_name for client in clients):
                raise ClientSyncError("an AuthPlane client already uses this managed name; review it before adoption")
            record = {"pending": True, "client_name": display_name, "redirect_uris": uris}
            records[name] = record
            _save_state(Path(path), state)
            request("POST", "/admin/clients", {
                "client_name": display_name,
                "redirect_uris": uris,
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
                "scope": "relay:events",
                "agent": False,
                "agent_description": "",
            })
            clients = _client_list(request)
            matches = [client for client in clients if client.get("name") == display_name]
            if len(matches) != 1 or type(matches[0].get("id")) is not str:
                raise ClientSyncError("AuthPlane did not return one uniquely identifiable managed OAuth client")
            client_id = matches[0]["id"]
            _verify_owned(matches[0], client_id, display_name)
            if matches[0].get("redirect_uris") != uris:
                raise ClientSyncError("AuthPlane registered unexpected OAuth redirect URIs")
            records[name] = {"client_id": client_id, "client_name": display_name}
            _save_state(Path(path), state)
            record = records[name]
        elif record.get("pending"):
            display_name = record["client_name"]
            matches = [client for client in _client_list(request) if client.get("name") == display_name]
            if len(matches) != 1:
                raise ClientSyncError("OAuth client registration was interrupted; review private AuthPlane state")
            client_id = matches[0].get("id")
            _verify_owned(matches[0], client_id, display_name)
            if matches[0].get("redirect_uris") != record["redirect_uris"] or record["redirect_uris"] != uris:
                raise ClientSyncError(
                    "interrupted OAuth client registration does not match configured redirects; review AuthPlane"
                )
            records[name] = {"client_id": client_id, "client_name": display_name}
            _save_state(Path(path), state)
            record = records[name]

        display_name = record["client_name"]
        client_id = record["client_id"]
        remote = request("GET", "/admin/clients/" + client_id)
        _verify_owned(remote, client_id, display_name)
        if remove:
            request("DELETE", "/admin/clients/" + client_id)
            records.pop(name)
            _save_state(Path(path), state)
            continue
        if not enabled:
            if remote.get("status") == "active":
                request("PATCH", "/admin/clients/" + client_id + "/suspend")
                remote = request("GET", "/admin/clients/" + client_id)
            if remote.get("status") != "suspended":
                raise ClientSyncError("AuthPlane did not suspend the managed OAuth client")
            continue
        if remote.get("status") == "suspended":
            request("PATCH", "/admin/clients/" + client_id + "/reactivate")
            remote = request("GET", "/admin/clients/" + client_id)
            _verify_owned(remote, client_id, display_name)
        if remote.get("status") != "active":
            raise ClientSyncError("managed OAuth client is not active in AuthPlane")
        if remote.get("redirect_uris") != uris:
            request("PATCH", "/admin/clients/" + client_id, {"redirect_uris": uris})
            remote = request("GET", "/admin/clients/" + client_id)
            _verify_owned(remote, client_id, display_name)
            if remote.get("redirect_uris") != uris:
                raise ClientSyncError("AuthPlane did not apply the managed OAuth redirect URIs")
    return {name: record.get("client_id") for name, record in records.items() if "client_id" in record}
