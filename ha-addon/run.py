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
from time import monotonic
from urllib.parse import quote_plus, urlencode

from edge import start_edge
from event_relay.core import NAME, Rejected, load_object, unique_object
from event_relay.oauth import OAuthResource
from event_relay.oauth_tunnel_discovery import LOCAL_ORIGIN, METADATA, reviewed_url
from event_relay.private_runtime import private_runtime
from event_relay.signed_oauth import AuthPlaneTokenVerifier
from event_relay.source_ha import HAEventAllowlist, HomeAssistantSource
from event_relay.sources import Feed, SourceRegistry
from event_relay.transport_ha import open_ha_subscription

DATA = Path("/data")
RELAY_PORT = 8765
AUTH_PORT = 9000
LIMIT = 16_384


def read_bounded(path, limit):
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("configuration or key file too large")
    return data


def secret(name, *, minimum=32):
    value = read_bounded(DATA / name, 264).rstrip(b"\r\n")
    if not minimum <= len(value) <= 256 or any(not 33 <= char <= 126 for char in value):
        raise ValueError("invalid private runtime credential")
    return value


def options():
    data = json.loads(read_bounded(DATA / "options.json", LIMIT), object_pairs_hook=unique_object)
    modes = {"auth_mode": "disabled", "authplane": False, "tunnel": False,
             "edge_oauth": False, "edge_mcp": False, "resource": "", "issuer": "",
             "owner": "", "tunnel_id": "", "ha_events_enabled": False, "ha_allowed_events": [],
             "ha_websocket_url": "", "ha_callback_url": ""}
    if type(data) is not dict or data.keys() - modes.keys():
        raise ValueError("unknown app option")
    for field, value in data.items():
        if type(value) is not type(modes[field]):
            raise ValueError("incorrect app option type")
    config = modes | data
    mode = config["auth_mode"]
    if mode not in ("disabled", "bearer", "oauth"):
        raise ValueError("unknown app authentication mode")
    if ((config["edge_oauth"] or mode == "oauth") and not config["authplane"]
            or (config["edge_mcp"] or config["tunnel"]) and mode == "disabled"):
        raise ValueError("opt-in requires a configured authentication mode and provider where applicable")
    if config["resource"] or mode == "oauth" or config["edge_mcp"]:
        resource = reviewed_url(config["resource"])
        if resource.path in ("", "/"):
            raise ValueError("supply the explicit MCP resource path")
    if config["issuer"] or config["authplane"]:
        issuer = reviewed_url(config["issuer"])
        if issuer.path:
            raise ValueError("this AuthPlane app requires an HTTPS origin issuer")
    if (config["owner"] or mode == "oauth") and (
        not NAME.fullmatch(config["owner"]) or config["owner"] == "synthetic"
    ):
        raise ValueError("use the explicit registered OAuth subject")
    if (config["tunnel"] or config["tunnel_id"]) and not re.fullmatch(r"tunnel_(?:[a-z0-9]{4}_)?[a-z0-9]{32}", config["tunnel_id"]):
        raise ValueError("invalid dedicated tunnel identifier")
    allowed = HAEventAllowlist(config["ha_allowed_events"])
    if config["ha_events_enabled"] and allowed.subscriptions() and mode != "oauth":
        raise ValueError("HA event delivery requires OAuth mode")
    if bool(config["ha_websocket_url"]) != bool(config["ha_callback_url"]):
        raise ValueError("configure both HA event URLs or leave both empty")
    return config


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
    except (OSError, ValueError, Rejected):
        raise SystemExit("Supervisor options.json is invalid or unreadable") from None
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        import pwd

        try:
            account = pwd.getpwnam("vscode")
            if account.pw_uid == 0 or account.pw_gid == 0:
                raise ValueError("invalid runtime account")
            os.setgroups([])
            os.setgid(account.pw_gid)
            os.setuid(account.pw_uid)
        except (KeyError, OSError, ValueError):
            raise SystemExit("Cannot switch to the unprivileged Relay runtime user") from None
    allowed = HAEventAllowlist(config["ha_allowed_events"])
    if config["ha_events_enabled"] and allowed.subscriptions() and mode != "oauth":
        raise ValueError("HA event delivery requires OAuth mode")
    if bool(config["ha_websocket_url"]) != bool(config["ha_callback_url"]):
        raise ValueError("configure both HA event URLs or leave both empty")
    return config


def run():
    config = startup_options()
    for option, binary in (("authplane", "/opt/authplane/authserver"),
                           ("tunnel", "/usr/local/bin/tunnel-client")):
        if config[option] and not Path(binary).is_file():
            raise SystemExit(f"{option} requires the optional local full build")
    mode = config["auth_mode"]
    allowed = HAEventAllowlist(config["ha_allowed_events"])
    ha_active = config["ha_events_enabled"] and bool(allowed.subscriptions())
    oauth = None
    bearer = None
    if mode == "oauth":
        parsed = reviewed_url(config["resource"])
        oauth_type = TunnelOnlyOAuth if config["tunnel"] and not config["edge_mcp"] else OAuthResource
        oauth = oauth_type(
            resource=config["resource"], issuer=config["issuer"],
            metadata_url="https://" + parsed.netloc + METADATA + parsed.path.rstrip("/"),
            owners={config["owner"]: {"fixture", "ha"} if ha_active else {"fixture"}},
            introspect=local_introspection(secret("introspection-client-id", minimum=8).decode("ascii"),
                                           secret("introspection-client-secret").decode("ascii")),
            verify_token=AuthPlaneTokenVerifier(read_bounded(DATA / "issuer-public.pem", 4096)),
        )
    else:
        bearer = secret("relay-bearer") if mode == "bearer" else secrets.token_hex(32).encode()

    def stop(_signal, _frame):
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    with ExitStack() as cleanup:
        children = []
        if config["authplane"]:
            provider_config = DATA / "authplane.yaml"
            if not provider_config.is_file():
                raise ValueError("reviewed private AuthPlane config is required")
            env = {
                "PATH": os.defpath, "HOME": str(DATA), "AUTHPLANE_SERVER_ISSUER": config["issuer"],
                "AUTHPLANE_SERVER_ADDRESS": "127.0.0.1:9000", "AUTHPLANE_ADMIN_ADDRESS": "127.0.0.1:9001",
                "AUTHPLANE_ADMIN_API_KEY": secret("authplane-admin-key").decode("ascii"),
                "AUTHPLANE_SESSION_SECRET": secret("authplane-session-secret").decode("ascii"),
                "AUTHPLANE_SESSION_SECURE": "true", "AUTHPLANE_STORAGE_DRIVER": "sqlite",
                "AUTHPLANE_STORAGE_SQLITE_PATH": str(DATA / "authplane.sqlite"),
                "AUTHPLANE_SIGNING_KEY_PATH": str(DATA / "authplane-signing.pem"),
                "AUTHPLANE_SIGNING_ALGORITHM": "RS256", "AUTHPLANE_DCR_MODE": "admin_only",
                "AUTHPLANE_DCR_DEFAULT_TOKEN_EXPIRY": "2m", "AUTHPLANE_CIMD_ENABLED": "false",
                "AUTHPLANE_TOKEN_EXCHANGE_ENABLED": "false", "AUTHPLANE_XAA_ENABLED": "false",
            }
            provider = subprocess.Popen(
                ["/opt/authplane/authserver", "--config", str(provider_config), "serve"],
                env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            children.append(provider)
            cleanup.callback(terminate, provider)
        feed = bind_source = approved_callback = accept = None
        if ha_active:
            try:
                import websockets.sync.client
            except ImportError:
                raise SystemExit("HA events require the optional websockets dependency") from None
            settings = {"websocket": config["ha_websocket_url"], "callback": config["ha_callback_url"]}
            if not any(settings.values()):
                settings = json.loads(read_bounded(DATA / "ha-source.json", LIMIT), object_pairs_hook=unique_object)
            if type(settings) is not dict or set(settings) != {"websocket", "callback"}:
                raise ValueError("expected approved HA WebSocket and callback URLs")
            approved_callback = settings["callback"]
            owner = config["owner"]
            token = secret("ha-source-token", minimum=1).decode("ascii")
            registry = SourceRegistry()
            cleanup.callback(registry.close)
            registry.register(owner, "ha", HomeAssistantSource(allowlist=allowed))
            feed = Feed(lambda: open_ha_subscription(settings["websocket"], token, allowlist=allowed))
            cleanup.callback(feed.close)

            def bind_source(endpoint):
                nonlocal accept

                def accept(raw):
                    try:
                        registry.ingest(owner, "ha", raw, lambda event: endpoint.receive_source(owner, event))
                    except Rejected:
                        # Keep a malformed or unrepresentable source frame out of delivery.
                        return

        with private_runtime(":memory:", bearer, secrets.token_bytes(32), oauth=oauth, port=RELAY_PORT,
                             approved_callback=approved_callback, bind_source=bind_source) as (server, _):
            if config["edge_oauth"] or config["edge_mcp"]:
                start_edge(cleanup, config)
            if config["tunnel"]:
                if not (DATA / "tunnel-runtime-key").is_file():
                    raise ValueError("private tunnel key file is required")
                env = {"PATH": os.defpath, "HOME": str(DATA), "MCP_SERVER_URL": "http://127.0.0.1:8765/mcp",
                       "CONTROL_PLANE_TUNNEL_ID": config["tunnel_id"], "HEALTH_LISTEN_ADDR": "127.0.0.1:8080"}
                if oauth:
                    if isinstance(oauth, TunnelOnlyOAuth):
                        env["HARPOON_ALLOW_PLAINTEXT_HTTP"] = "true"
                    issuer = reviewed_url(config["issuer"])
                    resource = reviewed_url(config["resource"])
                    env["MCP_OAUTH_TRUSTED_ORIGINS"] = "\n".join(
                        sorted({"https://" + issuer.netloc, "https://" + resource.netloc}))
                tunnel = subprocess.Popen(
                    ["/usr/local/bin/tunnel-client", "run", "--control-plane.api-key=file:/data/tunnel-runtime-key"],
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
    except (OSError, ValueError, Rejected):
        raise SystemExit("Relay app configuration or startup failed") from None
