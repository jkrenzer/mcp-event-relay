"""Private Relay app runner. Supervisor options are read once at start."""
import base64
from contextlib import ExitStack
from http.client import HTTPConnection, HTTPException
from hashlib import sha256
import json
import logging
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import subprocess
from tempfile import NamedTemporaryFile, TemporaryDirectory
from time import gmtime, monotonic, sleep
from urllib.parse import quote_plus, urlencode

from authplane_clients import ClientSyncError, sync_clients, validate_entries as validate_oauth_clients
from authplane_users import UserSyncError, sync_users
from edge import start_edge
from event_relay.callback_policy import CallbackPolicy
from event_relay.component_logs import start_component_log_forwarder
from event_relay.core import NAME, Rejected, load_object, unique_object, valid_owner
from event_relay.oauth import OAuthResource
from event_relay.oauth_tunnel_discovery import LOCAL_ORIGIN, METADATA, reviewed_url
from event_relay.private_runtime import private_runtime
from event_relay.signed_oauth import AuthPlaneTokenVerifier
from event_relay.scoped_bearer import EVENT_NAMES, ScopedBearer, grant_set
from event_relay.source_ha import HAEventAllowlist, HomeAssistantSource
from event_relay.source_webhook import WebhookSource
from event_relay.supervisor_discovery import discovery_uuid
from event_relay.sources import Feed, SourceRegistry
from event_relay.transport_ha import SUPERVISOR_HA_WS, open_ha_subscription, validate_ha_url

DATA = Path("/data")
CONFIG = Path("/config")
RELAY_PORT = 8765
AUTH_PORT = 9000
LIMIT = 16_384


LOG_LEVELS = {"debug": logging.DEBUG, "info": logging.INFO,
              "warning": logging.WARNING, "error": logging.ERROR}
AUTHPLANE_LOG_LEVELS = {"debug": "debug", "info": "info",
                        "warning": "warn", "error": "error"}
TUNNEL_LOG_LEVELS = {"debug": "debug", "info": "info",
                     "warning": "warn", "error": "warn"}
LOG = logging.getLogger("relay")


def configure_logging(level):
    formatter = logging.Formatter("%(asctime)sZ %(levelname)s [Relay] %(message)s",
                                  "%Y-%m-%dT%H:%M:%S")
    formatter.converter = gmtime
    handler = logging.StreamHandler()
    handler.setFormatter(formatter)
    LOG.handlers[:] = [handler]
    LOG.setLevel(LOG_LEVELS[level])
    LOG.propagate = False


class AppConfigError(ValueError):
    """Safe, operator-facing configuration error."""


def announce_webhook_source(source):
    """Publish secret-free discovery for the running local Relay App."""
    token = os.environ.get("SUPERVISOR_TOKEN")
    if not token:
        LOG.debug("Supervisor discovery skipped: no Supervisor token is available.")
        return None
    host = socket.gethostname()
    if not re.fullmatch(r"(?:local|core|[0-9a-f]{8})-event-relay", host):
        LOG.warning("Supervisor discovery skipped: Relay app hostname did not match its expected format.")
        return None
    body = json.dumps({"service": "event_relay_forwarder",
                       "config": {"host": host, "port": 8766, "source": source}},
                      separators=(",", ":")).encode("ascii")
    connection = HTTPConnection("supervisor", timeout=2)
    try:
        connection.request("POST", "/discovery", body=body,
                           headers={"Authorization": "Bearer " + token,
                                    "Content-Type": "application/json"})
        with connection.getresponse() as response:
            if not 200 <= response.status < 300:
                LOG.warning("Supervisor discovery request failed: status=%d", response.status)
                return None
            data = json.loads(response.read(4096))
    except (OSError, HTTPException, ValueError, TypeError):
        LOG.warning("Supervisor discovery request failed; local manual setup remains available.")
        return None
    finally:
        connection.close()


    try:
        identity = discovery_uuid(data)
    except ValueError:
        LOG.warning("Supervisor discovery response was invalid; local manual setup remains available.")
        return None
    LOG.info("Supervisor discovery announced the local Event Relay Forwarder source.")
    return identity


def webhook_discovery_sources(entries):
    """Return only explicitly opted-in HA integration sources for discovery."""
    return tuple(entry["name"] for entry in entries
                 if entry.get("discover_for_ha", False) is True
                 and entry.get("name") != "radius-canary"
                 and entry.get("events") == ["ha.event"])


def ensure_source_capacity(webhook_inputs, ha_active):
    """Keep the shared Relay source registry within its fixed capacity."""
    if len(webhook_inputs) + int(ha_active) > 16:
        raise AppConfigError("Event sources: signed webhook inputs and the active HA input share a 16-source limit.")


def withdraw_webhook_discovery(identity):
    token = os.environ.get("SUPERVISOR_TOKEN")
    if not token or type(identity) is not str or not re.fullmatch(r"[0-9a-f]{32}", identity):
        return
    connection = HTTPConnection("supervisor", timeout=2)
    try:
        connection.request("DELETE", "/discovery/" + identity,
                           headers={"Authorization": "Bearer " + token})
        with connection.getresponse() as response:
            response.read(1024)
            if not 200 <= response.status < 300:
                LOG.debug("Supervisor discovery withdrawal failed: status=%d", response.status)
    except (OSError, HTTPException):
        LOG.debug("Supervisor discovery withdrawal failed.")
    finally:
        connection.close()


def checked_grant(entry, location):
    try:
        grant_set(entry.get("sources"), kind="source")
    except ValueError:
        raise AppConfigError(f"{location}: Allowed sources must contain unique source names.") from None
    try:
        events = grant_set(entry.get("events"), kind="event")
    except ValueError:
        events = set()
    if not events or not events <= EVENT_NAMES:
        raise AppConfigError(
            f"{location}: choose relay.source.v1 or session.finished under Allowed Relay event types. "
            "Enter HA event names under Event input modules."
        )


def read_bounded(path, limit):
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("configuration or key file too large")
    return data


CREDENTIALS = {
    "relay-bearer": "relay_bearer",
    "ha-source-token": "ha_source_token",
    "introspection-client-id": "introspection_client_id",
    "introspection-client-secret": "introspection_client_secret",
    "authplane-admin-key": "authplane_admin_key",
    "authplane-session-secret": "authplane_session_secret",
    "tunnel-runtime-key": "tunnel_runtime_key",
}


def operator_file(name):
    """Prefer a user-supplied file, retaining the original path for upgrades."""
    for directory in (CONFIG, DATA):
        candidate = directory / name
        if candidate.is_symlink():
            raise AppConfigError("Configuration file references must point to regular files, without symlinks.")
        if candidate.exists():
            if not candidate.is_file():
                raise AppConfigError("Configuration file references must point to regular files.")
            return candidate
    return CONFIG / name


def generated_directory():
    return CONFIG / "authplane-generated" if CONFIG.is_dir() else DATA / "authplane-private"


def write_generated_file(target, contents):
    if target.is_symlink():
        raise AppConfigError("Generated credentials must be stored as regular files, without symlinks.")
    if not target.exists():
        with NamedTemporaryFile(dir=target.parent, delete=False) as pending:
            temporary = Path(pending.name)
            pending.write(contents)
            pending.flush()
            os.fsync(pending.fileno())
        try:
            os.link(temporary, target)
        except FileExistsError:
            pass
        finally:
            temporary.unlink()
    if target.is_symlink() or not target.is_file() or target.stat().st_mode & 0o077:
        raise AppConfigError("Generated credential file must be regular and readable only by its owner.")
    return target


def replace_generated_file(target, contents):
    """Atomically replace a private bootstrap record after validating its current file."""
    if target.is_symlink():
        raise AppConfigError("Generated credentials must be stored as regular files, without symlinks.")
    if target.exists() and (not target.is_file() or target.stat().st_mode & 0o077):
        raise AppConfigError("Generated credential file must be regular and readable only by its owner.")
    temporary = None
    try:
        with NamedTemporaryFile(dir=target.parent, delete=False) as pending:
            temporary = Path(pending.name)
            os.chmod(temporary, 0o600)
            pending.write(contents)
            pending.flush()
            os.fsync(pending.fileno())
        os.replace(temporary, target)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    if target.is_symlink() or not target.is_file() or target.stat().st_mode & 0o077:
        raise AppConfigError("Generated credential file must be regular and readable only by its owner.")
    return target


def generated_secret(name):
    target = generated_directory() / name
    legacy = DATA / "authplane-private" / name
    if target.exists() or target.is_symlink():
        return write_generated_file(target, b"")
    if target != legacy and (legacy.exists() or legacy.is_symlink()):
        contents = read_bounded(write_generated_file(legacy, b""), 258)
    else:
        contents = secrets.token_hex(32).encode("ascii") + b"\n"
    return write_generated_file(target, contents)


def selected_credential(entry, inline, reference, location="Credential"):
    value, name = entry.get(inline, ""), entry.get(reference, "")
    if (type(value) is not str or type(name) is not str or bool(value) == bool(name)
            or name and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", name)):
        raise AppConfigError(
            f"{location}: supply either {inline} or {reference}. A private file must be a filename in the App configuration folder."
        )
    return value, name


def credential_bytes(entry, inline, reference, maximum):
    value, name = selected_credential(entry, inline, reference)
    if value:
        return value.encode("ascii")
    path = operator_file(name)
    if not path.is_file():
        raise AppConfigError(f"{reference}: the selected private file is missing from the App configuration folder.")
    return read_bounded(path, maximum + 2).rstrip(b"\r\n")


def resolve_webhook_keys(entries):
    """Resolve each producer key once, in the unprivileged runtime, for registration."""
    resolved = {}
    fingerprints = set()
    for index, entry in enumerate(entries, 1):
        location = f"Signed webhook input {index}"
        try:
            key = credential_bytes(entry, "secret", "secret_file", 64)
        except UnicodeEncodeError:
            raise AppConfigError(f"{location}: signing key must be 32–64 printable ASCII characters.") from None
        if (not 32 <= len(key) <= 64
                or any(not 33 <= byte <= 126 for byte in key)):
            raise AppConfigError(f"{location}: signing key must be 32–64 printable ASCII characters.")
        fingerprint = sha256(key).digest()
        if fingerprint in fingerprints:
            raise AppConfigError("Signed webhook inputs: each source must use a distinct signing key.")
        fingerprints.add(fingerprint)
        resolved[entry["name"]] = key
    return resolved


def structured_settings(config):
    for group in ("credentials", "bearer_grants", "oauth_grants", "oauth_users", "oauth_clients",
                  "webhook_inputs", "inputs"):
        if len(config[group]) > 16 or any(type(entry) is not dict for entry in config[group]):
            raise ValueError("invalid or oversized structured app settings")
    names = set()
    for entry in config["credentials"]:
        name = entry.get("name")
        if (type(name) is not str or name not in CREDENTIALS.values() or name in names
                or entry.keys() - {"name", "value", "file"} or config[name]):
            raise ValueError("invalid, duplicate or ambiguous structured credential")
        selected_credential(entry, "value", "file")
        names.add(name)
    for group, identity in (("bearer_grants", "owner"), ("oauth_grants", "subject")):
        identities = set()
        for index, grant in enumerate(config[group], 1):
            location = f"{group} entry {index}"
            owner = grant.get(identity)
            fields = {identity, "sources", "events"}
            if group == "bearer_grants":
                fields |= {"token", "token_file"}
                selected_credential(grant, "token", "token_file", location)
            identity_ok = valid_owner(owner) if group == "oauth_grants" else (
                type(owner) is str and NAME.fullmatch(owner)
            )
            if (grant.keys() - fields or not identity_ok
                    or owner == "synthetic" or owner in identities):
                raise ValueError("invalid or duplicate grant identity")
            checked_grant(grant, location)
            identities.add(owner)
    if config["bearer_grants"] and ("relay_bearer" in names or any(
        config[key] for key in ("bearer_sources", "bearer_events", "relay_bearer")
    )):
        raise ValueError("choose structured or legacy bearer grants")
    names = set()
    emails = set()
    for index, entry in enumerate(config["oauth_users"], 1):
        location = f"OAuth user {index}"
        name, email = entry.get("name"), entry.get("email")
        if (entry.keys() - {"name", "email", "enabled", "password", "password_file", "sources", "events"}
                or type(name) is not str or not NAME.fullmatch(name) or name in names
                or type(email) is not str or not re.fullmatch(r"[a-z0-9._+%-]{1,64}@[a-z0-9.-]{1,180}\.[a-z]{2,24}", email)
                or email.endswith("@retired.invalid")
                or email in emails or type(entry.get("enabled")) is not bool):
            raise AppConfigError(f"{location}: check for a unique account name, lowercase sign-in email and an Allow sign-in toggle.")
        if entry["enabled"] or entry.get("password") or entry.get("password_file"):
            selected_credential(entry, "password", "password_file", location)
        checked_grant(entry, location)
        names.add(name)
        emails.add(email)
    try:
        validate_oauth_clients(config["oauth_clients"])
    except ClientSyncError as exc:
        raise AppConfigError(str(exc)) from None
    if config["oauth_clients"] and (config["auth_mode"] != "oauth" or not config["authplane"]):
        raise AppConfigError("OAuth clients: select OAuth and Run private AuthPlane before managing clients.")
    webhook_inputs = config["webhook_inputs"]
    if webhook_inputs:
        if config["auth_mode"] not in ("oauth", "scoped_bearer"):
            raise AppConfigError("Signed webhook inputs: enable OAuth or scoped Bearer authentication.")
        webhook_names = set()
        discovery_names = []
        for index, source_entry in enumerate(webhook_inputs, 1):
            location = f"Signed webhook input {index}"
            source_name = source_entry.get("name")
            events = source_entry.get("events")
            if (source_entry.keys() - {"name", "owner", "events", "secret", "secret_file",
                                      "discover_for_ha"}
                    or type(source_entry.get("discover_for_ha", False)) is not bool
                    or type(source_name) is not str or not NAME.fullmatch(source_name)
                    or source_name in webhook_names
                    or type(source_entry.get("owner")) is not str
                    or not valid_owner(source_entry["owner"])
                    or source_entry["owner"] == "synthetic"
                    or type(events) is not list
                    or not 1 <= len(events) <= 16
                    or any(type(event) is not str or not NAME.fullmatch(event) for event in events)
                    or len(set(events)) != len(events)):
                raise AppConfigError(
                    f"{location}: check its unique source name, owner, discovery toggle and "
                    "1–16 exact event types."
                )
            selected_credential(source_entry, "secret", "secret_file", location + " signing key")
            if source_entry.get("discover_for_ha", False):
                if source_name == "radius-canary" or events != ["ha.event"]:
                    raise AppConfigError(
                        f"{location}: HA discovery is reserved for one Forwarder source "
                        "that accepts only the Relay event type ha.event."
                    )
                discovery_names.append(source_name)
            webhook_names.add(source_name)
        if len(discovery_names) > 1:
            raise AppConfigError("HA discovery: configure at most one discovered source per Relay App.")
    inputs = config["inputs"]
    if inputs:
        if len(inputs) != 1 or any(config[key] for key in (
            "ha_events_enabled", "ha_allowed_events", "ha_websocket_url", "ha_callback_url", "ha_source_token",
        )) or "ha_source_token" in names:
            raise ValueError("configure one structured HA input or use the legacy HA settings")
        entry = inputs[0]
        if (entry.keys() - {"name", "kind", "enabled", "owner", "websocket_url", "callback_url",
                            "callback_urls", "allowed_events", "token", "token_file"}
                or entry.get("kind") != "homeassistant-event"
                or type(entry.get("name")) is not str or not NAME.fullmatch(entry["name"])
                or type(entry.get("enabled")) is not bool
                or type(entry.get("owner", "")) is not str
                or entry.get("owner") and not valid_owner(entry["owner"])
                or entry.get("owner") == "synthetic"
                or any(type(entry.get(key, "")) is not str for key in ("websocket_url", "callback_url"))
                or type(entry.get("callback_urls", [])) is not list
                or len(entry.get("callback_urls", [])) + bool(entry.get("callback_url", "")) > 16
                or any(type(value) is not str for value in entry.get("callback_urls", []))
                or entry.get("owner") and config["owner"] not in ("", entry["owner"])):
            raise AppConfigError("Event input modules: check Source name, Source type and Source owner.")
        try:
            allowed = HAEventAllowlist(entry.get("allowed_events", []))
        except ValueError as exc:
            raise AppConfigError(f"Event input modules / Home Assistant event names: {exc}.") from None
        websocket_url = entry.get("websocket_url", "")
        if websocket_url:
            try:
                validate_ha_url(websocket_url)
            except ValueError:
                raise AppConfigError(
                    "Home Assistant connection: leave it blank, use the built-in address, "
                    "or enter a secure wss:// URL ending in /api/websocket."
                ) from None
        callback = entry.get("callback_url", "")
        callback_urls = entry.get("callback_urls", [])
        if callback or callback_urls:
            try:
                CallbackPolicy(callback or None, approved_urls=callback_urls, resolve=None, send=None)
            except ValueError:
                raise AppConfigError(
                    "Allowed callback URLs: use up to 16 HTTPS URLs or path prefixes ending in /*, on port 443."
                ) from None
        if entry["enabled"] and allowed.subscriptions():
            if not entry.get("owner"):
                raise AppConfigError("Source owner: choose the account allowed to receive this source.")
            if not callback and not callback_urls:
                raise AppConfigError("Allowed callback URLs: add at least one approved HTTPS destination before enabling HA listening.")
        if entry.get("token") or entry.get("token_file") or entry["enabled"] and allowed.subscriptions():
            selected_credential(entry, "token", "token_file", "Home Assistant access token")
        config.update(owner=entry.get("owner") or config["owner"], ha_events_enabled=entry["enabled"],
                      ha_allowed_events=entry.get("allowed_events", []),
                      ha_websocket_url=entry.get("websocket_url", ""), ha_callback_url=entry.get("callback_url", ""))
    else:
        webhook_names = {entry["name"] for entry in webhook_inputs}
        if config["ha_events_enabled"] and HAEventAllowlist(config["ha_allowed_events"]).subscriptions():
            if "ha" in webhook_names:
                raise AppConfigError("Source names: signed webhook inputs cannot reuse the legacy HA source name 'ha'.")
    if inputs and webhook_inputs and config["ha_events_enabled"] and bool(
        HAEventAllowlist(config["ha_allowed_events"]).subscriptions()
    ):
        input_name = inputs[0]["name"]
        if input_name in {entry["name"] for entry in webhook_inputs}:
            raise AppConfigError("Source names: a signed webhook input cannot reuse the Home Assistant input source name.")
    active_ha = config["ha_events_enabled"] and bool(
        HAEventAllowlist(config["ha_allowed_events"]).subscriptions())
    ensure_source_capacity(webhook_inputs, active_ha)


def secret(config, name, *, minimum=32, maximum=256, generate=False):
    key = CREDENTIALS[name]
    configured = config[key]
    entry = next((entry for entry in config["credentials"] if entry["name"] == key), None)
    if entry is not None:
        value = credential_bytes(entry, "value", "file", maximum)
    elif configured:
        value = configured.encode("ascii")
    else:
        path = operator_file(name)
        if generate and not path.exists():
            path = generated_secret(name)
        try:
            value = read_bounded(path, maximum + 2).rstrip(b"\r\n")
        except OSError:
            raise AppConfigError(f"{key}: enter the credential or provide a readable {name} file in the App configuration folder.") from None
    if not minimum <= len(value) <= maximum or any(not 33 <= char <= 126 for char in value):
        raise AppConfigError(f"{key}: the credential is invalid. Check its length and remove surrounding spaces.")
    return value


def options():
    data = json.loads(read_bounded(DATA / "options.json", LIMIT), object_pairs_hook=unique_object)
    modes = {"log_level": "info", "auth_mode": "disabled", "authplane": False, "authplane_admin_ui": False, "tunnel": False,
             "edge_oauth": False, "edge_mcp": False, "resource": "", "issuer": "",
             "owner": "", "tunnel_id": "", "ha_events_enabled": False, "ha_allowed_events": [],
             "ha_websocket_url": "", "ha_callback_url": "", "bearer_sources": [], "bearer_events": [],
             "credentials": [], "bearer_grants": [], "oauth_grants": [], "oauth_users": [],
             "oauth_clients": [], "webhook_inputs": [], "inputs": []}
    modes.update(dict.fromkeys(CREDENTIALS.values(), ""))
    if type(data) is not dict or data.keys() - modes.keys():
        raise AppConfigError("options contain an unknown setting or are not a mapping.")
    for field, value in data.items():
        if type(value) is not type(modes[field]):
            raise AppConfigError(f"option {field} has the wrong type for the App schema.")
    config = modes | data
    legacy_notice = config["log_level"] == "notice"
    if legacy_notice:
        config["log_level"] = "info"
    if config["log_level"] not in LOG_LEVELS:
        raise AppConfigError("Log level: choose debug, info, warning or error.")
    structured_settings(config)
    if legacy_notice:
        config["_legacy_notice_migrated"] = True
    mode = config["auth_mode"]
    if mode not in ("disabled", "bearer", "scoped_bearer", "oauth"):
        raise ValueError("unknown app authentication mode")
    if ((config["edge_oauth"] or config["authplane_admin_ui"] or mode == "oauth") and not config["authplane"]
            or (config["edge_mcp"] or config["tunnel"]) and mode == "disabled"):
        raise AppConfigError("OAuth and AuthPlane proxy settings require Run private AuthPlane. Tunnel and direct MCP require an active authentication mode.")
    if config["oauth_users"] and mode != "oauth":
        raise AppConfigError("Managed OAuth users: select OAuth as the Relay authentication mode.")
    if config["resource"] or mode == "oauth" or config["edge_mcp"]:
        try:
            resource = reviewed_url(config["resource"])
        except ValueError:
            raise AppConfigError("Canonical MCP resource URL: enter the verified HTTPS Relay resource URL.") from None
        if resource.path in ("", "/"):
            raise AppConfigError("Canonical MCP resource URL: include the exact MCP path.")
    if config["issuer"] or config["authplane"]:
        try:
            issuer = reviewed_url(config["issuer"])
        except ValueError:
            raise AppConfigError("Canonical OAuth issuer: enter the verified HTTPS AuthPlane address.") from None
        if issuer.path:
            raise AppConfigError("Canonical OAuth issuer: use the HTTPS origin without a path or trailing slash.")
    if (config["owner"] or mode == "oauth" and not (config["oauth_grants"] or config["oauth_users"])) and (
        not valid_owner(config["owner"]) or config["owner"] == "synthetic"
    ):
        raise AppConfigError("Existing account subject: enter the issuer-assigned subject or configure an OAuth user or grant.")
    if (config["tunnel"] or config["tunnel_id"]) and not re.fullmatch(r"tunnel_(?:[a-z0-9]{4}_)?[a-z0-9]{32}", config["tunnel_id"]):
        raise AppConfigError("Dedicated tunnel ID: copy the tunnel ID from OpenAI Platform Tunnels.")
    allowed = HAEventAllowlist(config["ha_allowed_events"])
    if config["ha_events_enabled"] and allowed.subscriptions() and mode not in ("oauth", "scoped_bearer"):
        raise AppConfigError("Event input modules: select OAuth or Scoped Bearer before turning on HA event listening.")
    if config["bearer_sources"]:
        grant_set(config["bearer_sources"], kind="source")
    if config["bearer_events"] and not grant_set(config["bearer_events"], kind="event") <= EVENT_NAMES:
        raise AppConfigError("Scoped bearer MCP event names: select relay.source.v1 or session.finished.")
    if mode == "scoped_bearer" and (config["bearer_sources"] or config["bearer_events"] or config["relay_bearer"]):
        if not (config["owner"] and config["bearer_sources"] and config["bearer_events"]):
            raise ValueError("scoped bearer settings require owner, sources and events")
    return config


def bundled_issuer_pem(provider):
    from cryptography.hazmat.primitives import serialization
    from jwt.algorithms import RSAAlgorithm

    deadline = monotonic() + 8
    while provider.poll() is None and monotonic() < deadline:
        connection = HTTPConnection("127.0.0.1", AUTH_PORT, timeout=min(1, max(0.01, deadline - monotonic())))
        try:
            connection.request("GET", "/.well-known/jwks.json")
            with connection.getresponse() as response:
                if response.status != 200:
                    raise AppConfigError("OAuth signing key: bundled AuthPlane did not return HTTP 200 from its local JWKS.")
                body = response.read(8193)
                if len(body) > 8192:
                    raise ValueError("JWKS exceeds the input limit")
            document = json.loads(body, object_pairs_hook=unique_object)
            keys = document.get("keys") if isinstance(document, dict) else None
            if type(keys) is not list or len(keys) != 1 or type(keys[0]) is not dict:
                raise ValueError("expected one JWK")
            key = keys[0]
            if (key.get("kty") != "RSA" or key.get("alg", "RS256") != "RS256"
                    or key.get("use", "sig") != "sig" or set(key) & {"d", "p", "q", "dp", "dq", "qi", "oth"}
                    or not isinstance(key.get("n"), str) or not re.fullmatch(r"[A-Za-z0-9_-]{342,683}", key["n"])
                    or not isinstance(key.get("e"), str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,8}", key["e"])):
                raise ValueError("expected a bounded RSA signing key")
            public = RSAAlgorithm.from_jwk({field: key[field] for field in ("kty", "n", "e")})
            return public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        except (ConnectionRefusedError, TimeoutError, HTTPException):
            sleep(0.1)
        except AppConfigError:
            raise
        except (ValueError, Rejected, OSError):
            raise AppConfigError("OAuth signing key: bundled AuthPlane JWKS must contain one valid RS256 public key.") from None
        finally:
            connection.close()
    raise AppConfigError("OAuth signing key: bundled AuthPlane's local JWKS did not become ready. Check AuthPlane startup.")


def prepare_issuer_keys(default_path, private_state):
    private_file = operator_file("issuer-private.pem")
    public_file = operator_file("issuer-public.pem")
    provided = private_file.is_file(), public_file.is_file()
    if not any(provided):
        message = ("No issuer PEM files supplied. AuthPlane will reuse its stored signing key "
                   "or generate its own if none exists.")
        LOG.info(message)
        return default_path, None
    if not all(provided) or private_file.parent != public_file.parent:
        raise AppConfigError("OAuth signing keys: supply both issuer-private.pem and issuer-public.pem, or remove both.")
    if private_file.stat().st_mode & 0o077:
        raise AppConfigError("OAuth signing keys: restrict issuer-private.pem to its owner (mode 0600 or 0400).")

    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

    try:
        private_key = serialization.load_pem_private_key(read_bounded(private_file, 8192), password=None)
        public_key = serialization.load_pem_public_key(read_bounded(public_file, 4096))
    except (OSError, ValueError, TypeError, UnsupportedAlgorithm):
        raise AppConfigError("OAuth signing keys: provide readable unencrypted RSA private and public PEM files.") from None
    if (not isinstance(private_key, RSAPrivateKey) or not isinstance(public_key, RSAPublicKey)
            or not 2048 <= public_key.key_size <= 4096
            or private_key.public_key().public_numbers() != public_key.public_numbers()):
        raise AppConfigError("OAuth signing keys: provide a matching RSA key pair (2048 to 4096 bits).")
    public_pem = public_key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    key_id = sha256(public_pem).hexdigest()
    destination = private_state / ("imported-signing-" + key_id)
    key_files = {
        "current.pem": private_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                 serialization.NoEncryption()),
        "current.kid": key_id.encode("ascii"),
        "current.alg": b"RS256",
    }
    try:
        if not destination.exists() and not destination.is_symlink():
            with TemporaryDirectory(dir=private_state) as temporary:
                staged = Path(temporary) / "key"
                staged.mkdir(mode=0o700)
                for name, value in key_files.items():
                    write_generated_file(staged / name, value)
                staged.rename(destination)
        if destination.is_symlink() or not destination.is_dir() or destination.stat().st_mode & 0o077:
            raise OSError("invalid private key directory")
        for name, expected in key_files.items():
            path = destination / name
            if (path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o077
                    or read_bounded(path, 8192) != expected):
                raise OSError("stored key material differs from imported pair")
    except (OSError, ValueError):
        raise AppConfigError("OAuth signing keys: could not initialize or verify the protected AuthPlane key store.") from None
    LOG.info("Using the supplied issuer signing key pair from protected AuthPlane storage.")
    return destination, public_pem


def local_introspection(client, password):
    credential = f"{quote_plus(client)}:{quote_plus(password)}".encode("ascii")
    header = "Basic " + base64.b64encode(credential).decode("ascii")

    def introspect(token):
        connection = HTTPConnection("127.0.0.1", AUTH_PORT, timeout=1.5)
        try:
            connection.request("POST", "/oauth/introspect",
                               urlencode({"token": token, "token_type_hint": "access_token"}),
                               {"Authorization": header, "Content-Type": "application/x-www-form-urlencoded"})
            with connection.getresponse() as response:
                if response.status != 200:
                    raise OSError("private introspection failed")
                return load_object(response.read(2049))
        except (HTTPException, Rejected):
            raise OSError("invalid private introspection response") from None
        finally:
            connection.close()
    return introspect


def configured_credential(config, name):
    option = CREDENTIALS[name]
    if config[option] or any(entry["name"] == option for entry in config["credentials"]):
        return True
    path = operator_file(name)
    return path.exists() or path.is_symlink()


def authplane_cli(config, provider_config, env, *arguments):
    command = ["/opt/authplane/authserver"]
    if provider_config.is_file():
        command.extend(("--config", str(provider_config)))
    command.extend(arguments)
    try:
        result = subprocess.run(command, env=env, capture_output=True, timeout=12, check=False)
    except subprocess.TimeoutExpired:
        raise AppConfigError("AuthPlane setup: the private admin CLI timed out. Check AuthPlane startup.") from None
    except OSError:
        raise AppConfigError("AuthPlane setup: the bundled private admin CLI could not run.") from None
    if result.returncode:
        raise AppConfigError(
            f"AuthPlane setup: the private admin CLI failed (exit {result.returncode}). Check AuthPlane startup and private state."
        )
    if len(result.stdout) > LIMIT or len(result.stderr) > LIMIT:
        raise AppConfigError("AuthPlane setup: the private admin CLI returned an oversized response.")
    return result.stdout, result.stderr


def parse_authplane_client_create(output, error_output):
    def field_values(field, minimum):
        pattern = (rb"(?:^|[\s,])" + field + rb"=([A-Za-z0-9._-]{"
                   + str(minimum).encode() + rb",256})(?=$|[\s,])")
        return re.findall(pattern, output)

    identifiers = field_values(b"id", 8)
    secrets_found = field_values(b"client_secret", 32)
    if (len(identifiers) != 1 or len(secrets_found) != 1
            or secrets_found[0] in error_output):
        raise ValueError("unexpected CLI response")
    return identifiers[0].decode("ascii"), secrets_found[0].decode("ascii")


def authplane_admin_request(env, method, path, body=None):
    connection = HTTPConnection("127.0.0.1", 9001, timeout=2)
    try:
        expected = {"GET": 200, "POST": 201, "PATCH": 200, "DELETE": 204}.get(method)
        if expected is None:
            raise AppConfigError("AuthPlane setup: unsupported private Admin API operation.")
        headers = {"Authorization": "Bearer " + env["AUTHPLANE_ADMIN_API_KEY"]}
        payload = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            payload = json.dumps(body, separators=(",", ":"))
        connection.request(method, path, body=payload, headers=headers)
        with connection.getresponse() as response:
            if response.status != expected:
                raise AppConfigError("AuthPlane setup: the private Admin API rejected its local request.")
            body = response.read(LIMIT + 1)
            if len(body) > LIMIT:
                raise AppConfigError("AuthPlane setup: the private Admin API returned an oversized response.")
        return json.loads(body, object_pairs_hook=unique_object) if body else None
    except AppConfigError:
        raise
    except (HTTPException, OSError, ValueError, Rejected):
        raise AppConfigError("AuthPlane setup: the private Admin API did not return valid local data.") from None
    finally:
        connection.close()


def authplane_admin_json(env, path):
    return authplane_admin_request(env, "GET", path)


def authplane_resources(config, provider_config, env):
    output, _ = authplane_cli(config, provider_config, env, "admin", "resource", "list", "--json")
    try:
        document = json.loads(output, object_pairs_hook=unique_object)
        resources = document if type(document) is list else document.get("resources")
        matches = [item for item in resources if type(item) is dict and item.get("uri") == config["resource"]]
    except (AttributeError, TypeError, UnicodeDecodeError, ValueError, Rejected):
        raise AppConfigError("AuthPlane setup: could not read the private resource list.") from None
    if len(matches) != 1:
        raise AppConfigError("AuthPlane setup: AuthPlane must contain exactly one resource matching the configured MCP URL.")
    slug = matches[0].get("slug")
    if type(slug) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", slug):
        raise AppConfigError("AuthPlane setup: the matching resource has an invalid local slug.")
    return slug


def authplane_clients(env):
    document = authplane_admin_json(env, "/admin/clients")
    clients = document if type(document) is list else document.get("clients", document.get("items", document.get("data")))
    if type(clients) is not list or any(type(client) is not dict for client in clients):
        raise AppConfigError("AuthPlane setup: the private Admin API returned an invalid client list.")
    return clients


def verify_introspection_client(env, client):
    matches = [item for item in authplane_clients(env)
               if item.get("name") == client["client_name"] and item.get("id") == client["client_id"]]
    if len(matches) != 1:
        raise AppConfigError("AuthPlane setup: the saved introspection client is missing or changed; review its private state.")
    remote = matches[0]
    if (remote.get("grant_types") != ["client_credentials"]
            or remote.get("token_endpoint_auth_method") != "client_secret_basic"
            or remote.get("scope") != "relay:events"
            or remote.get("status") != "active"):
        raise AppConfigError("AuthPlane setup: the introspection client grant, authentication, scope, or status changed.")


def ensure_introspection_binding(config, provider_config, env, client, allow_initial_bind):
    resource_slug = authplane_resources(config, provider_config, env)
    if resource_slug != client["resource_slug"]:
        raise AppConfigError("AuthPlane setup: the saved introspection client is bound to a different resource.")
    verify_introspection_client(env, client)
    policy = authplane_admin_json(env, f"/admin/resources/{resource_slug}/policy/runtime/client-ids")
    client_ids = policy.get("client_ids") if type(policy) is dict else None
    if type(client_ids) is not list or any(type(value) is not str for value in client_ids):
        raise AppConfigError("AuthPlane setup: the private resource policy is invalid.")
    if client["client_id"] not in client_ids:
        if not allow_initial_bind:
            raise AppConfigError("AuthPlane setup: the saved introspection client's resource binding was removed; review and restore it explicitly.")
        authplane_cli(config, provider_config, env, "admin", "resource", "runtime-client", "add",
                      "--slug", resource_slug, "--client-id", client["client_id"])
        policy = authplane_admin_json(env, f"/admin/resources/{resource_slug}/policy/runtime/client-ids")
        client_ids = policy.get("client_ids") if type(policy) is dict else None
        if type(client_ids) is not list or client["client_id"] not in client_ids:
            raise AppConfigError("AuthPlane setup: the introspection client could not be bound to the exact MCP resource.")


def generated_introspection_client(config):
    path = generated_directory() / "introspection-client.json"
    if path.is_symlink():
        raise AppConfigError("AuthPlane setup: the generated introspection credential must be a regular private file.")
    if not path.exists():
        return None
    try:
        if not path.is_file() or path.stat().st_mode & 0o077:
            raise ValueError("unsafe file")
        document = json.loads(read_bounded(path, 2048), object_pairs_hook=unique_object)
        if (type(document) is not dict
                or set(document) != {"schema_version", "issuer", "resource", "resource_slug", "client_name",
                                    "client_id", "client_secret", "binding_state"}
                or type(document["schema_version"]) is not int or document["schema_version"] != 1
                or document["issuer"] != config["issuer"] or document["resource"] != config["resource"]
                or type(document["resource_slug"]) is not str
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", document["resource_slug"])
                or type(document["client_name"]) is not str
                or document["client_name"] != "event-relay-introspection"
                or type(document["client_id"]) is not str
                or not re.fullmatch(r"[A-Za-z0-9._-]{8,256}", document["client_id"])
                or type(document["client_secret"]) is not str
                or not re.fullmatch(r"[A-Za-z0-9._-]{32,256}", document["client_secret"])
                or type(document["binding_state"]) is not str
                or document["binding_state"] not in ("pending", "active")):
            raise ValueError("invalid credential record")
    except (OSError, TypeError, ValueError, Rejected):
        raise AppConfigError("AuthPlane setup: the saved introspection credential is invalid or unreadable.") from None
    return document


def resolve_introspection_credentials(config, provider_config, env, custom_provider_config):
    names = ("introspection-client-id", "introspection-client-secret")
    provided = [configured_credential(config, name) for name in names]
    if any(provided):
        if not all(provided):
            raise AppConfigError("AuthPlane introspection: provide both client ID and secret, or leave both empty for automatic setup.")
        return (secret(config, names[0], minimum=8).decode("ascii"),
                secret(config, names[1]).decode("ascii"))

    if custom_provider_config:
        raise AppConfigError(
            "AuthPlane introspection: provide both credentials for a custom authplane.yaml; automatic client setup requires the bundled default configuration."
        )
    client = generated_introspection_client(config)
    created = False
    if client is None:
        resource_slug = authplane_resources(config, provider_config, env)
        name = "event-relay-introspection"
        if any(item.get("client_name", item.get("name")) == name for item in authplane_clients(env)):
            raise AppConfigError(
                "AuthPlane setup: a client with the Relay introspection name already exists but its private secret was not saved. Provide both credentials or remove the orphan through the private Admin API."
            )
        output, error_output = authplane_cli(
            config, provider_config, env, "admin", "client", "create", "--name", name,
            "--grant-types", "client_credentials", "--auth-method", "client_secret_basic",
            "--scope", "relay:events")
        try:
            client_id, client_secret = parse_authplane_client_create(output, error_output)
            client = {
                "schema_version": 1,
                "issuer": config["issuer"],
                "resource": config["resource"],
                "resource_slug": resource_slug,
                "client_name": name,
                "client_id": client_id,
                "client_secret": client_secret,
                "binding_state": "pending",
            }
            target = generated_directory() / "introspection-client.json"
            write_generated_file(target, (json.dumps(client, sort_keys=True) + "\n").encode("utf-8"))
            saved = generated_introspection_client(config)
            if saved != client:
                raise ValueError("saved client differs")
            created = True
        except (UnicodeDecodeError, ValueError):
            raise AppConfigError(
                "AuthPlane setup: client creation returned an unexpected response; no credential was logged. Check private AuthPlane state."
            ) from None
        LOG.info("Created the resource-bound AuthPlane introspection client in protected App configuration.")
    if client["binding_state"] == "active":
        ensure_introspection_binding(config, provider_config, env, client, allow_initial_bind=False)
    else:
        verify_introspection_client(env, client)
        ensure_introspection_binding(config, provider_config, env, client, allow_initial_bind=True)
        client["binding_state"] = "active"
        if created or generated_introspection_client(config)["binding_state"] == "pending":
            replace_generated_file(generated_directory() / "introspection-client.json",
                                  (json.dumps(client, sort_keys=True) + "\n").encode("utf-8"))
    return client["client_id"], client["client_secret"]


def terminate(child):
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=4)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=4)


def prepare_relay_storage(uid=None, gid=None):
    """Create the owner-only persistent MCP/source state directory."""
    directory = DATA / "relay-state"
    directory.mkdir(mode=0o700, exist_ok=True)
    if directory.is_symlink() or not directory.is_dir():
        raise AppConfigError("Relay storage: /data/relay-state must be a regular private directory.")
    if uid is not None and gid is not None:
        # Reclaim existing app state before chmod; the runtime container drops
        # CAP_FOWNER and must never need broader permissions to secure it.
        os.chown(directory, os.geteuid(), os.getegid())
    os.chmod(directory, 0o700)
    database = directory / "relay.sqlite"
    if database.is_symlink() or database.exists() and not database.is_file():
        raise AppConfigError("Relay storage: relay.sqlite must be a regular file.")
    if not database.exists():
        descriptor = os.open(database, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(descriptor)
    if database.stat().st_mode & 0o077:
        raise AppConfigError("Relay storage: relay.sqlite permissions must be owner-only.")
    if uid is not None and gid is not None:
        os.chown(database, uid, gid)
        # Keep the directory writable by root until the database is ready.
        os.chown(directory, uid, gid)
    return database


class TunnelOnlyOAuth(OAuthResource):
    def challenge(self, status):
        challenge = f'Bearer resource_metadata="{LOCAL_ORIGIN}{self.metadata_path}", scope="relay:events"'
        if status == 403:
            challenge += ', error="insufficient_scope"'
        return challenge


def startup_options():
    try:
        config = options()
    except PermissionError:
        raise SystemExit("Cannot read Supervisor options.json: permission denied") from None
    except FileNotFoundError:
        raise SystemExit("Supervisor options.json is missing") from None
    except AppConfigError:
        raise
    except (OSError, ValueError, Rejected):
        raise SystemExit("Configuration: Supervisor options.json is invalid or unreadable. Check the App YAML.") from None
    os.umask(0o077)
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        import pwd

        try:
            account = pwd.getpwnam("vscode")
            if account.pw_uid == 0 or account.pw_gid == 0:
                raise ValueError("invalid runtime account")
            if config["authplane"]:
                private = DATA / "authplane-private"
                private.mkdir(mode=0o700, exist_ok=True)
                if private.is_symlink() or private.stat().st_mode & 0o077:
                    raise ValueError("invalid AuthPlane private data directory")
                os.chown(private, account.pw_uid, account.pw_gid)
                generated = generated_directory()
                if generated != private:
                    generated.mkdir(mode=0o700, exist_ok=True)
                    if generated.is_symlink() or not generated.is_dir() or generated.stat().st_mode & 0o077:
                        raise AppConfigError("The authplane-generated configuration folder must be a private directory.")
                    os.chown(generated, account.pw_uid, account.pw_gid)
            prepare_relay_storage(account.pw_uid, account.pw_gid)
            os.setgroups([])
            os.setgid(account.pw_gid)
            os.setuid(account.pw_uid)
        except AppConfigError:
            raise
        except (KeyError, OSError, ValueError):
            raise SystemExit("Cannot switch to the unprivileged Relay runtime user") from None
    else:
        prepare_relay_storage()
    return config


def run():
    config = startup_options()
    legacy_notice = config.pop("_legacy_notice_migrated", False)
    configure_logging(config["log_level"])
    if legacy_notice:
        LOG.warning("Saved log level 'notice' has been retired; using 'info'. Update the App setting to Info.")
    LOG.debug("Options validated. Authentication mode=%s", config["auth_mode"])
    for option, binary in (("authplane", "/opt/authplane/authserver"),
                           ("tunnel", "/usr/local/bin/tunnel-client")):
        if config[option] and not Path(binary).is_file():
            raise SystemExit(f"{option} runtime is missing from the App image")
    mode = config["auth_mode"]
    allowed = HAEventAllowlist(config["ha_allowed_events"])
    ha_active = config["ha_events_enabled"] and bool(allowed.subscriptions())
    input_config = config["inputs"][0] if config["inputs"] else None
    source_name = input_config["name"] if input_config else "ha"
    approved_callback = (input_config.get("callback_url") if input_config else
                         config.get("ha_callback_url")) or None
    approved_callbacks = input_config.get("callback_urls", []) if input_config else []
    if approved_callback is None and not approved_callbacks:
        LOG.debug("No callback allowlist configured; MCP events/subscribe will be denied until "
                  "an exact callback URL or path-prefix wildcard is approved.")
    oauth = None
    bearer = None
    def stop(_signal, _frame):
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    with ExitStack() as cleanup:
        children = []
        managed = {}
        subjects = {}
        blocked = set()
        issuer_pem = None
        imported_public = None
        if config["authplane"]:
            provider_config = operator_file("authplane.yaml")
            custom_provider_config = provider_config.is_file()
            if custom_provider_config and not os.access(provider_config, os.R_OK):
                raise AppConfigError("Run private AuthPlane: make authplane.yaml readable by the Relay runtime user.")
            private = DATA / "authplane-private"
            private.mkdir(mode=0o700, exist_ok=True)
            if private.is_symlink() or private.stat().st_mode & 0o077:
                raise ValueError("invalid AuthPlane private data directory")
            state_dir = DATA if any((DATA / name).exists() for name in
                                    ("authplane.sqlite", "authplane-signing.pem")) else private
            signing_path, imported_public = prepare_issuer_keys(state_dir / "authplane-signing.pem", private)
            LOG.debug("Starting bundled AuthPlane with %s resource configuration.",
                      "operator-supplied" if custom_provider_config else "App")
            env = {
                "PATH": os.defpath, "HOME": str(DATA), "AUTHPLANE_SERVER_ISSUER": config["issuer"],
                "AUTHPLANE_SERVER_ADDRESS": "127.0.0.1:9000",
                "AUTHPLANE_ADMIN_ADDRESS": ("0.0.0.0:9001" if config["authplane_admin_ui"] else "127.0.0.1:9001"),
                "AUTHPLANE_ADMIN_ENABLED": "true",
                "AUTHPLANE_ADMIN_API_KEY": secret(config, "authplane-admin-key", generate=True).decode("ascii"),
                "AUTHPLANE_SESSION_SECRET": secret(config, "authplane-session-secret", generate=True).decode("ascii"),
                "AUTHPLANE_SESSION_SECURE": "true", "AUTHPLANE_STORAGE_DRIVER": "sqlite",
                "AUTHPLANE_STORAGE_SQLITE_PATH": str(state_dir / "authplane.sqlite"),
                "AUTHPLANE_SIGNING_KEY_PATH": str(signing_path), "AUTHPLANE_SIGNING_KEY_STORE": "keyfile",
                "AUTHPLANE_SIGNING_ALGORITHM": "RS256", "AUTHPLANE_DCR_MODE": "admin_only",
                "AUTHPLANE_DCR_DEFAULT_TOKEN_EXPIRY": "2m", "AUTHPLANE_CIMD_ENABLED": "false",
                "AUTHPLANE_TOKEN_EXCHANGE_ENABLED": "false", "AUTHPLANE_XAA_ENABLED": "false",
                "AUTHPLANE_LOG_LEVEL": AUTHPLANE_LOG_LEVELS[config["log_level"]],
                "AUTHPLANE_LOG_FORMAT": "json", "AUTHPLANE_LOG_STDOUT": "true",
            }
            provider_command = ["/opt/authplane/authserver"]
            if custom_provider_config:
                provider_command.extend(("--config", str(provider_config)))
            elif config["resource"]:
                env.update(AUTHPLANE_RESOURCE_URI=config["resource"], AUTHPLANE_RESOURCE_SCOPES="relay:events")
            provider = subprocess.Popen(
                [*provider_command, "serve"],
                env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, encoding="utf-8", errors="replace", bufsize=1)
            children.append(provider)
            cleanup.callback(terminate, provider)
            start_component_log_forwarder(provider, "AuthPlane")
            if mode == "oauth" or imported_public is not None:
                LOG.debug("Checking the bundled AuthPlane loopback JWKS.")
                issuer_pem = bundled_issuer_pem(provider)
                if imported_public is not None and issuer_pem != imported_public:
                    raise AppConfigError("OAuth signing keys: AuthPlane JWKS does not match the imported key pair.")
            LOG.debug("Reconciling configured OAuth users.")
            for entry in config["oauth_users"]:
                password = b""
                if entry["enabled"]:
                    if entry.get("password"):
                        password = entry["password"].encode("utf-8")
                    else:
                        password = credential_bytes(entry, "password", "password_file", 72)
                        password.decode("utf-8")
                    if not 12 <= len(password) <= 72 or any(byte < 32 for byte in password):
                        raise AppConfigError("OAuth users / Sign-in password: use 12 to 72 UTF-8 bytes without control characters.")
                managed[entry["name"]] = entry | {"password": password}
            try:
                subjects, blocked = sync_users(private / "managed-users.json", managed,
                                               env["AUTHPLANE_ADMIN_API_KEY"])
            except UserSyncError as exc:
                raise AppConfigError(str(exc)) from None
            except (OSError, ValueError, HTTPException, KeyError, TypeError) as exc:
                status = provider.poll()
                if status is not None:
                    raise AppConfigError(
                        f"AuthPlane exited during startup (exit {status}). Check authplane.yaml in the App configuration folder and private state."
                    ) from None
                raise AppConfigError(
                    f"AuthPlane user sync failed ({type(exc).__name__}). Check the private admin key, managed-user state, "
                    "and whether a configured sign-in email already exists."
                ) from None
            if config["oauth_clients"]:
                if custom_provider_config:
                    raise AppConfigError("OAuth clients: YAML provisioning requires the bundled AuthPlane configuration.")
                try:
                    managed_client_ids = sync_clients(
                        generated_directory() / "managed-oauth-clients.json", config["oauth_clients"],
                        lambda method, path, body=None: authplane_admin_request(env, method, path, body),
                    )
                except ClientSyncError as exc:
                    raise AppConfigError(str(exc)) from None
                for name, client_id in managed_client_ids.items():
                    LOG.debug("Managed OAuth client ready: name=%s client_id=%s", name, client_id)
        if mode == "oauth":
            parsed = reviewed_url(config["resource"])
            oauth_type = TunnelOnlyOAuth if config["tunnel"] and not config["edge_mcp"] else OAuthResource
            grants = list(config["oauth_grants"])
            if any(grant["subject"] in (set(subjects.values()) | blocked) for grant in grants):
                raise ValueError("managed OAuth subjects must use their YAML user grants")
            grants.extend({"subject": subjects[name], "sources": entry["sources"], "events": entry["events"]}
                          for name, entry in managed.items() if name in subjects)
            if input_config and config["owner"] in subjects:
                config["owner"] = subjects[config["owner"]]
            owners = ({grant["subject"]: grant["sources"] for grant in grants} if grants or managed or blocked else
                      {config["owner"]: {"fixture", source_name} if ha_active else {"fixture"}})
            event_grants = {grant["subject"]: grant["events"] for grant in grants}
            introspection_id, introspection_secret = resolve_introspection_credentials(
                config, provider_config, env, custom_provider_config)
            oauth = oauth_type(
                resource=config["resource"], issuer=config["issuer"],
                metadata_url="https://" + parsed.netloc + METADATA + parsed.path.rstrip("/"),
                owners=owners, event_grants=event_grants,
                introspect=local_introspection(introspection_id, introspection_secret),
                verify_token=AuthPlaneTokenVerifier(issuer_pem),
            )
        elif mode == "scoped_bearer":
            if config["bearer_grants"]:
                grants = [{key: entry[key] for key in ("owner", "sources", "events")} | {
                    "token": credential_bytes(entry, "token", "token_file", 256).decode("ascii"),
                } for entry in config["bearer_grants"]]
            elif config["bearer_sources"]:
                grants = [{"owner": config["owner"], "token": secret(config, "relay-bearer").decode("ascii"),
                           "sources": config["bearer_sources"], "events": config["bearer_events"]}]
            else:
                grants = json.loads(read_bounded(operator_file("bearer-grants.json"), LIMIT), object_pairs_hook=unique_object)
            oauth = ScopedBearer(grants)

        else:
            bearer = secret(config, "relay-bearer") if mode == "bearer" else secrets.token_hex(32).encode()

        if ha_active and not oauth.allows(config["owner"], "relay.source.v1", source_name):
            raise AppConfigError("Event input modules: the selected owner needs a grant for this source and relay.source.v1.")

        feed = bind_source = accept = None
        registry = None
        webhook_sources = {}
        if ha_active or config["webhook_inputs"]:
            registry = SourceRegistry(DATA / "relay-state" / "relay.sqlite")
            cleanup.callback(registry.close)
        webhook_keys = resolve_webhook_keys(config["webhook_inputs"])
        for entry in config["webhook_inputs"]:
            source = entry["name"]
            owner = subjects.get(entry["owner"], entry["owner"]) if isinstance(oauth, OAuthResource) else entry["owner"]
            if not oauth or not oauth.allows(owner, "relay.source.v1", source):
                raise AppConfigError(
                    "Signed forwarder input: its owner needs relay.source.v1 access for this source."
                )
            key = webhook_keys[entry["name"]]
            adapter = WebhookSource(key, set(entry["events"]))
            registry.register(owner, source, adapter)
            webhook_sources[source] = (registry, adapter, owner)
            LOG.debug("Registered the signed forwarder source: source=%s event_types=%d",
                      source, len(entry["events"]))
        if ha_active:
            settings = {"websocket": config["ha_websocket_url"], "callback": config["ha_callback_url"]}
            if not settings["callback"] and not input_config:
                settings = json.loads(read_bounded(operator_file("ha-source.json"), LIMIT), object_pairs_hook=unique_object)
            if type(settings) is not dict or set(settings) != {"websocket", "callback"}:
                raise ValueError("expected approved HA WebSocket and callback URLs")
            approved_callback = settings["callback"] or None
            owner = config["owner"]
            token = (credential_bytes(input_config, "token", "token_file", 1024) if input_config else
                     secret(config, "ha-source-token", minimum=1, maximum=1024)).decode("ascii")
            registry.register(owner, source_name, HomeAssistantSource(allowlist=allowed))
            feed = Feed(lambda: open_ha_subscription(
                settings["websocket"] or SUPERVISOR_HA_WS, token,
                allowlist=allowed, source_name=source_name))
            cleanup.callback(feed.close)

            def bind_source(endpoint):
                nonlocal accept

                def accept(raw):
                    try:
                        registry.ingest(owner, source_name, raw, lambda event: endpoint.receive_source(owner, event))
                    except Rejected:
                        # Keep a malformed or unrepresentable source frame out of delivery.
                        return

        with private_runtime(DATA / "relay-state" / "relay.sqlite", bearer, secrets.token_bytes(32),
                             oauth=oauth, port=RELAY_PORT,
                             approved_callback=approved_callback, approved_callbacks=approved_callbacks,
                             bind_source=bind_source, webhook_sources=webhook_sources) as (server, _):
            if config["edge_oauth"] or config["edge_mcp"] or webhook_sources:
                start_edge(cleanup, config)
            for source_name in webhook_discovery_sources(config["webhook_inputs"]):
                identity = announce_webhook_source(source_name)
                if identity is not None:
                    cleanup.callback(withdraw_webhook_discovery, identity)
            if config["tunnel"]:
                LOG.debug("Starting the configured Secure MCP Tunnel on loopback.")
                env = {"PATH": os.defpath, "HOME": str(DATA), "MCP_SERVER_URL": "http://127.0.0.1:8765/mcp",
                       "CONTROL_PLANE_TUNNEL_ID": config["tunnel_id"], "HEALTH_LISTEN_ADDR": "127.0.0.1:8080"}
                env["CONTROL_PLANE_API_KEY"] = secret(config, "tunnel-runtime-key").decode("ascii")
                if isinstance(oauth, OAuthResource):
                    if isinstance(oauth, TunnelOnlyOAuth):
                        env["HARPOON_ALLOW_PLAINTEXT_HTTP"] = "true"
                    issuer = reviewed_url(config["issuer"])
                    resource = reviewed_url(config["resource"])
                    env["MCP_OAUTH_TRUSTED_ORIGINS"] = "\n".join(
                        sorted({"https://" + issuer.netloc, "https://" + resource.netloc}))
                tunnel = subprocess.Popen(
                    ["/usr/local/bin/tunnel-client", "run",
                     f"--log.level={TUNNEL_LOG_LEVELS[config['log_level']]}",
                     "--log.format=json"],
                    env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    text=True, encoding="utf-8", errors="replace", bufsize=1)
                children.append(tunnel)
                cleanup.callback(terminate, tunnel)
                start_component_log_forwarder(tunnel, "TunnelClient")
            LOG.info("Relay app ready on container loopback")
            while all(child.poll() is None for child in children):
                server.handle_request()
                if feed is not None:
                    if feed.step(monotonic(), accept):
                        LOG.warning("Home Assistant source or event delivery failed; retrying with bounded backoff.")
            status = next(child.returncode for child in children if child.returncode is not None)
            raise AppConfigError(f"An optional App process exited (status {status}). Check its configuration.")


if __name__ == "__main__":
    configure_logging("info")
    try:
        run()
    except AppConfigError as exc:
        LOG.error("Relay configuration: %s", exc)
        raise SystemExit(1) from None
    except (OSError, ValueError, Rejected) as exc:
        LOG.debug("Startup failed with exception type %s.", type(exc).__name__)
        LOG.error("Relay startup: check private files, OAuth settings and network configuration.")
        raise SystemExit(1) from None
    except SystemExit as exc:
        if isinstance(exc.code, str):
            LOG.error("%s", exc.code)
            raise SystemExit(1) from None
        raise
