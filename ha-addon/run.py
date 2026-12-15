"""Private Relay app runner. Supervisor options are read once at start."""
import base64
from contextlib import ExitStack
from http.client import HTTPConnection, HTTPException
import json
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess
from tempfile import NamedTemporaryFile
from time import monotonic, sleep
from urllib.parse import quote_plus, urlencode

from authplane_users import sync_users
from edge import start_edge
from event_relay.callback_policy import CallbackPolicy
from event_relay.core import NAME, Rejected, load_object, unique_object
from event_relay.oauth import OAuthResource
from event_relay.oauth_tunnel_discovery import LOCAL_ORIGIN, METADATA, reviewed_url
from event_relay.private_runtime import private_runtime
from event_relay.signed_oauth import AuthPlaneTokenVerifier
from event_relay.scoped_bearer import EVENT_NAMES, ScopedBearer, grant_set
from event_relay.source_ha import HAEventAllowlist, HomeAssistantSource
from event_relay.sources import Feed, SourceRegistry
from event_relay.transport_ha import SUPERVISOR_HA_WS, open_ha_subscription, validate_ha_url

DATA = Path("/data")
RELAY_PORT = 8765
AUTH_PORT = 9000
LIMIT = 16_384


class AppConfigError(ValueError):
    """Safe, operator-facing configuration error."""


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


def generated_secret(name):
    target = DATA / "authplane-private" / name
    if not target.exists():
        with NamedTemporaryFile(dir=target.parent, delete=False) as pending:
            temporary = Path(pending.name)
            pending.write(secrets.token_hex(32).encode("ascii") + b"\n")
            pending.flush()
            os.fsync(pending.fileno())
        try:
            os.link(temporary, target)
        except FileExistsError:
            pass
        finally:
            temporary.unlink()
    return target


def selected_credential(entry, inline, reference, location="Credential"):
    value, name = entry.get(inline, ""), entry.get(reference, "")
    if (type(value) is not str or type(name) is not str or bool(value) == bool(name)
            or name and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", name)):
        raise AppConfigError(
            f"{location}: supply either {inline} or {reference}. A private file must be a filename under /data."
        )
    return value, name


def credential_bytes(entry, inline, reference, maximum):
    value, name = selected_credential(entry, inline, reference)
    if value:
        return value.encode("ascii")
    path = DATA / name
    if path.is_symlink() or not path.is_file():
        raise AppConfigError(f"{reference}: the selected private file is missing or is not a regular file under /data.")
    return read_bounded(path, maximum + 2).rstrip(b"\r\n")


def structured_settings(config):
    for group in ("credentials", "bearer_grants", "oauth_grants", "oauth_users", "inputs"):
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
            if (grant.keys() - fields or type(owner) is not str or not NAME.fullmatch(owner)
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
    inputs = config["inputs"]
    if inputs:
        if len(inputs) != 1 or any(config[key] for key in (
            "ha_events_enabled", "ha_allowed_events", "ha_websocket_url", "ha_callback_url", "ha_source_token",
        )) or "ha_source_token" in names:
            raise ValueError("configure one structured HA input or use the legacy HA settings")
        entry = inputs[0]
        if (entry.keys() - {"name", "kind", "enabled", "owner", "websocket_url", "callback_url",
                            "allowed_events", "token", "token_file"}
                or entry.get("kind") != "homeassistant-event"
                or type(entry.get("name")) is not str or not NAME.fullmatch(entry["name"])
                or type(entry.get("enabled")) is not bool
                or type(entry.get("owner", "")) is not str
                or entry.get("owner") and not NAME.fullmatch(entry["owner"])
                or entry.get("owner") == "synthetic"
                or any(type(entry.get(key, "")) is not str for key in ("websocket_url", "callback_url"))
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
        if callback:
            try:
                CallbackPolicy(callback, resolve=None, send=None)
            except ValueError:
                raise AppConfigError("Approved delivery URL: enter the exact HTTPS callback URL.") from None
        if entry["enabled"] and allowed.subscriptions():
            if not entry.get("owner"):
                raise AppConfigError("Source owner: choose the account allowed to receive this source.")
            if not callback:
                raise AppConfigError("Approved delivery URL: enter the approved HTTPS callback before enabling.")
        if entry.get("token") or entry.get("token_file") or entry["enabled"] and allowed.subscriptions():
            selected_credential(entry, "token", "token_file", "Home Assistant access token")
        config.update(owner=entry.get("owner") or config["owner"], ha_events_enabled=entry["enabled"],
                      ha_allowed_events=entry.get("allowed_events", []),
                      ha_websocket_url=entry.get("websocket_url", ""), ha_callback_url=entry.get("callback_url", ""))


def secret(config, name, *, minimum=32, maximum=256, generate=False):
    key = CREDENTIALS[name]
    configured = config[key]
    entry = next((entry for entry in config["credentials"] if entry["name"] == key), None)
    if entry is not None:
        value = credential_bytes(entry, "value", "file", maximum)
    elif configured:
        value = configured.encode("ascii")
    else:
        path = DATA / name
        if generate and not path.exists():
            path = generated_secret(name)
        try:
            value = read_bounded(path, maximum + 2).rstrip(b"\r\n")
        except OSError:
            raise AppConfigError(f"{key}: enter the credential or provide a readable /data/{name} file.") from None
    if not minimum <= len(value) <= maximum or any(not 33 <= char <= 126 for char in value):
        raise AppConfigError(f"{key}: the credential is invalid. Check its length and remove surrounding spaces.")
    return value


def options():
    data = json.loads(read_bounded(DATA / "options.json", LIMIT), object_pairs_hook=unique_object)
    modes = {"auth_mode": "disabled", "authplane": False, "authplane_admin_ui": False, "tunnel": False,
             "edge_oauth": False, "edge_mcp": False, "resource": "", "issuer": "",
             "owner": "", "tunnel_id": "", "ha_events_enabled": False, "ha_allowed_events": [],
             "ha_websocket_url": "", "ha_callback_url": "", "bearer_sources": [], "bearer_events": [],
             "credentials": [], "bearer_grants": [], "oauth_grants": [], "oauth_users": [], "inputs": []}
    modes.update(dict.fromkeys(CREDENTIALS.values(), ""))
    if type(data) is not dict or data.keys() - modes.keys():
        raise AppConfigError("options contain an unknown setting or are not a mapping.")
    for field, value in data.items():
        if type(value) is not type(modes[field]):
            raise AppConfigError(f"option {field} has the wrong type for the App schema.")
    config = modes | data
    structured_settings(config)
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
        not NAME.fullmatch(config["owner"]) or config["owner"] == "synthetic"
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
    if not config["inputs"] and config["ha_websocket_url"] and not config["ha_callback_url"]:
        raise ValueError("an explicit HA WebSocket URL requires an approved callback")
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


def issuer_verifier(provider):
    try:
        pem = read_bounded(DATA / "issuer-public.pem", 4096)
    except FileNotFoundError:
        if provider is None or (DATA / "issuer-public.pem").is_symlink():
            raise AppConfigError("OAuth signing key: install the trusted AuthPlane public key at /data/issuer-public.pem.") from None
        pem = bundled_issuer_pem(provider)
    except OSError:
        raise AppConfigError("OAuth signing key: make /data/issuer-public.pem readable by the Relay runtime user.") from None
    except ValueError:
        raise AppConfigError("OAuth signing key: /data/issuer-public.pem must contain one public key within 4096 bytes.") from None
    try:
        return AuthPlaneTokenVerifier(pem)
    except ValueError:
        raise AppConfigError(
            "OAuth signing key: /data/issuer-public.pem must contain the matching AuthPlane RSA public key (2048 to 4096 bits)."
        ) from None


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


def terminate(child):
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=4)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=4)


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
            os.setgroups([])
            os.setgid(account.pw_gid)
            os.setuid(account.pw_uid)
        except (KeyError, OSError, ValueError):
            raise SystemExit("Cannot switch to the unprivileged Relay runtime user") from None
    return config


def run():
    config = startup_options()
    for option, binary in (("authplane", "/opt/authplane/authserver"),
                           ("tunnel", "/usr/local/bin/tunnel-client")):
        if config[option] and not Path(binary).is_file():
            raise SystemExit(f"{option} runtime is missing from the App image")
    mode = config["auth_mode"]
    allowed = HAEventAllowlist(config["ha_allowed_events"])
    ha_active = config["ha_events_enabled"] and bool(allowed.subscriptions())
    input_config = config["inputs"][0] if config["inputs"] else None
    source_name = input_config["name"] if input_config else "ha"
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
        if config["authplane"]:
            provider_config = DATA / "authplane.yaml"
            if not provider_config.is_file():
                raise AppConfigError("Run private AuthPlane: provide the reviewed configuration at /data/authplane.yaml.")
            private = DATA / "authplane-private"
            private.mkdir(mode=0o700, exist_ok=True)
            if private.is_symlink() or private.stat().st_mode & 0o077:
                raise ValueError("invalid AuthPlane private data directory")
            state_dir = DATA if any((DATA / name).exists() for name in
                                    ("authplane.sqlite", "authplane-signing.pem")) else private
            env = {
                "PATH": os.defpath, "HOME": str(DATA), "AUTHPLANE_SERVER_ISSUER": config["issuer"],
                "AUTHPLANE_SERVER_ADDRESS": "127.0.0.1:9000",
                "AUTHPLANE_ADMIN_ADDRESS": ("0.0.0.0:9001" if config["authplane_admin_ui"] else "127.0.0.1:9001"),
                "AUTHPLANE_ADMIN_ENABLED": "true",
                "AUTHPLANE_ADMIN_API_KEY": secret(config, "authplane-admin-key", generate=True).decode("ascii"),
                "AUTHPLANE_SESSION_SECRET": secret(config, "authplane-session-secret", generate=True).decode("ascii"),
                "AUTHPLANE_SESSION_SECURE": "true", "AUTHPLANE_STORAGE_DRIVER": "sqlite",
                "AUTHPLANE_STORAGE_SQLITE_PATH": str(state_dir / "authplane.sqlite"),
                "AUTHPLANE_SIGNING_KEY_PATH": str(state_dir / "authplane-signing.pem"),
                "AUTHPLANE_SIGNING_ALGORITHM": "RS256", "AUTHPLANE_DCR_MODE": "admin_only",
                "AUTHPLANE_DCR_DEFAULT_TOKEN_EXPIRY": "2m", "AUTHPLANE_CIMD_ENABLED": "false",
                "AUTHPLANE_TOKEN_EXCHANGE_ENABLED": "false", "AUTHPLANE_XAA_ENABLED": "false",
            }
            provider = subprocess.Popen(
                ["/opt/authplane/authserver", "--config", str(provider_config), "serve"],
                env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            children.append(provider)
            cleanup.callback(terminate, provider)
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
            except (OSError, ValueError, HTTPException, KeyError, TypeError):
                status = provider.poll()
                if status is not None:
                    raise AppConfigError(
                        f"AuthPlane exited during startup (exit {status}). Check /data/authplane.yaml and private state."
                    ) from None
                raise AppConfigError(
                    "AuthPlane user sync failed. Check the private admin key, managed-user state, "
                    "and whether a configured sign-in email already exists."
                ) from None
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
            oauth = oauth_type(
                resource=config["resource"], issuer=config["issuer"],
                metadata_url="https://" + parsed.netloc + METADATA + parsed.path.rstrip("/"),
                owners=owners, event_grants=event_grants,
                introspect=local_introspection(secret(config, "introspection-client-id", minimum=8).decode("ascii"),
                                               secret(config, "introspection-client-secret").decode("ascii")),
                verify_token=issuer_verifier(provider),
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
                grants = json.loads(read_bounded(DATA / "bearer-grants.json", LIMIT), object_pairs_hook=unique_object)
            oauth = ScopedBearer(grants)

        else:
            bearer = secret(config, "relay-bearer") if mode == "bearer" else secrets.token_hex(32).encode()

        if ha_active and not oauth.allows(config["owner"], "relay.source.v1", source_name):
            raise AppConfigError("Event input modules: the selected owner needs a grant for this source and relay.source.v1.")

        feed = bind_source = approved_callback = accept = None
        if ha_active:
            settings = {"websocket": config["ha_websocket_url"], "callback": config["ha_callback_url"]}
            if not settings["callback"] and not input_config:
                settings = json.loads(read_bounded(DATA / "ha-source.json", LIMIT), object_pairs_hook=unique_object)
            if type(settings) is not dict or set(settings) != {"websocket", "callback"}:
                raise ValueError("expected approved HA WebSocket and callback URLs")
            approved_callback = settings["callback"]
            owner = config["owner"]
            token = (credential_bytes(input_config, "token", "token_file", 1024) if input_config else
                     secret(config, "ha-source-token", minimum=1, maximum=1024)).decode("ascii")
            registry = SourceRegistry()
            cleanup.callback(registry.close)
            registry.register(owner, source_name, HomeAssistantSource(allowlist=allowed))
            feed = Feed(lambda: open_ha_subscription(settings["websocket"] or SUPERVISOR_HA_WS, token, allowlist=allowed))
            cleanup.callback(feed.close)

            def bind_source(endpoint):
                nonlocal accept

                def accept(raw):
                    try:
                        registry.ingest(owner, source_name, raw, lambda event: endpoint.receive_source(owner, event))
                    except Rejected:
                        # Keep a malformed or unrepresentable source frame out of delivery.
                        return

        with private_runtime(":memory:", bearer, secrets.token_bytes(32), oauth=oauth, port=RELAY_PORT,
                             approved_callback=approved_callback, bind_source=bind_source) as (server, _):
            if config["edge_oauth"] or config["edge_mcp"]:
                start_edge(cleanup, config)
            if config["tunnel"]:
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
                    ["/usr/local/bin/tunnel-client", "run"],
                    env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                children.append(tunnel)
                cleanup.callback(terminate, tunnel)
            print("Relay app ready on container loopback", flush=True)
            while all(child.poll() is None for child in children):
                server.handle_request()
                if feed is not None:
                    feed.step(monotonic(), accept)
            raise SystemExit("optional app process exited")


if __name__ == "__main__":
    try:
        run()
    except AppConfigError as exc:
        raise SystemExit(f"Relay configuration: {exc}") from None
    except (OSError, ValueError, Rejected):
        raise SystemExit("Relay startup: check private files, OAuth settings and network configuration.") from None
