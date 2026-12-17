"""Local Docker smoke for the app entrypoint. Uses only synthetic data."""
from contextlib import contextmanager, closing
import base64
from http.client import HTTPConnection
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time
from urllib.parse import urlencode

DATA = Path("/data")
CONFIG = Path("/config")
RELAY = 8765
EDGE = 8766
AUTH_PORT = 9000
ISSUER = "https://issuer.relay.internal"
RESOURCE_HOST = "relay.relay.internal"


def request(port, path, *, method="GET", headers=None, body=None):
    with closing(HTTPConnection("127.0.0.1", port, timeout=1)) as conn:
        conn.request(method, path, body=body, headers=headers or {})
        response = conn.getresponse()
        return response.status, response.read()


def eventually(operation, child):
    deadline = time.monotonic() + 8
    while child.poll() is None and time.monotonic() < deadline:
        try:
            return operation()
        except OSError:
            time.sleep(0.1)
    raise AssertionError("app test readiness timed out")


def parse_cli_field(output, name, minimum):
    pattern = rf"(?:^|[\s,]){re.escape(name)}=([A-Za-z0-9._-]{{{minimum},256}})(?=$|[\s,])"
    return re.findall(pattern, output)


@contextmanager
def app(config):
    (DATA / "options.json").write_text(json.dumps(config), encoding="utf-8")
    child = subprocess.Popen([sys.executable, "/relay/run.py"])
    try:
        yield child
    finally:
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=6)


def refused(port):
    try:
        request(port, "/")
    except ConnectionRefusedError:
        return
    raise AssertionError("optional listener started by default")


def authplane_cli_env():
    sys.path.insert(0, "/relay")
    import run as relay

    config = relay.options()
    private = DATA / "authplane-private"
    state = DATA if any((DATA / name).exists() for name in
                        ("authplane.sqlite", "authplane-signing.pem")) else private
    provider_config = relay.operator_file("authplane.yaml")
    env = {
        "PATH": os.defpath,
        "HOME": str(DATA),
        "AUTHPLANE_SERVER_ISSUER": config["issuer"],
        "AUTHPLANE_SERVER_ADDRESS": "127.0.0.1:9000",
        "AUTHPLANE_ADMIN_ADDRESS": "127.0.0.1:9001",
        "AUTHPLANE_ADMIN_ENABLED": "true",
        "AUTHPLANE_ADMIN_API_KEY": relay.secret(config, "authplane-admin-key", generate=True).decode("ascii"),
        "AUTHPLANE_SESSION_SECRET": relay.secret(config, "authplane-session-secret", generate=True).decode("ascii"),
        "AUTHPLANE_SESSION_SECURE": "true",
        "AUTHPLANE_STORAGE_DRIVER": "sqlite",
        "AUTHPLANE_STORAGE_SQLITE_PATH": str(state / "authplane.sqlite"),
        "AUTHPLANE_SIGNING_KEY_PATH": str(relay.prepare_issuer_keys(state / "authplane-signing.pem", private)[0]),
        "AUTHPLANE_SIGNING_KEY_STORE": "keyfile",
        "AUTHPLANE_SIGNING_ALGORITHM": "RS256",
        "AUTHPLANE_DCR_MODE": "admin_only",
        "AUTHPLANE_DCR_DEFAULT_TOKEN_EXPIRY": "2m",
        "AUTHPLANE_CIMD_ENABLED": "false",
        "AUTHPLANE_TOKEN_EXCHANGE_ENABLED": "false",
        "AUTHPLANE_XAA_ENABLED": "false",
        **({"AUTHPLANE_RESOURCE_URI": config["resource"], "AUTHPLANE_RESOURCE_SCOPES": "relay:events"}
           if config["resource"] and not provider_config.is_file() else {}),
    }
    return env, provider_config


def verify_authplane_admin_cli():
    env, provider_config = authplane_cli_env()

    def cli(*args):
        command = ["/opt/authplane/authserver"]
        if provider_config.is_file():
            command.extend(("--config", str(provider_config)))
        command.extend(args)
        result = subprocess.run(command, env=env,
                                capture_output=True, timeout=6, user=1000, group=1000,
                                extra_groups=[])
        if result.returncode:
            raise AssertionError(f"bundled AuthPlane admin CLI failed ({result.returncode})")
        return result

    result = cli("admin", "resource", "list", "--json")
    resources = json.loads(result.stdout.decode("utf-8", errors="strict"))
    if isinstance(resources, dict):
        resources = resources.get("resources", [])
    resource_uri = json.loads((DATA / "options.json").read_text(encoding="utf-8"))["resource"]
    assert any(item.get("uri") == resource_uri for item in resources)
    match = next(item for item in resources if item.get("uri") == resource_uri)
    created = cli("admin", "client", "create", "--name", "synthetic-relay-introspection",
                  "--grant-types", "client_credentials", "--auth-method", "client_secret_basic",
                  "--scope", "relay:events")
    try:
        output = created.stdout.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise AssertionError("bundled AuthPlane client-create stdout encoding changed") from None
    ids = parse_cli_field(output, "id", 8)
    client_secrets = parse_cli_field(output, "client_secret", 32)
    punctuation_secret = "S" * 47 + "."
    assert parse_cli_field("id=synthetic_id_123 client_secret=" + punctuation_secret + "\n",
                           "client_secret", 32) == [punctuation_secret]
    if len(ids) != 1 or len(client_secrets) != 1 or client_secrets[0].encode() in created.stderr:
        raise AssertionError("bundled AuthPlane client-create credential stream contract changed")
    client_id = ids[0]
    status, body = request(9001, "/admin/clients", headers={
        "Authorization": "Bearer " + env["AUTHPLANE_ADMIN_API_KEY"]})
    assert status == 200
    clients = json.loads(body)
    if isinstance(clients, dict):
        clients = clients.get("clients", clients.get("items", clients.get("data", [])))
    client = next((item for item in clients if item.get("client_name", item.get("name"))
                   == "synthetic-relay-introspection"
                   and (item.get("client_id") or item.get("id")) == client_id), None)
    assert client is not None, f"AuthPlane CLI client absent from admin list: {[sorted(item) for item in clients]}"
    cli("admin", "resource", "runtime-client", "add", "--slug", match["slug"], "--client-id", client_id)
    status, body = request(9001, f"/admin/resources/{match['slug']}/policy/runtime/client-ids",
                           headers={"Authorization": "Bearer " + env["AUTHPLANE_ADMIN_API_KEY"]})
    assert status == 200 and client_id in json.loads(body).get("client_ids", [])


def main():
    assert set(os.listdir("/sys/class/net")) == {"lo"}
    assert subprocess.run(["/opt/authplane/authserver", "version"], check=True,
                          capture_output=True).stdout.find(b"0.2.4") >= 0
    assert Path("/usr/local/bin/tunnel-client").is_file()
    with app({}) as child:
        assert eventually(lambda: request(RELAY, "/mcp", method="POST"), child)[0] == 401
        for port in (EDGE, 9000, 9001, 8080):
            refused(port)
    print("PASS fail-closed default with every optional listener off", flush=True)

    def make_secret(name):
        value = secrets.token_hex(32)
        (CONFIG / name).write_text(value, encoding="ascii")
        return value

    bearer = make_secret("relay-bearer")
    config = {"auth_mode": "bearer", "authplane": True, "edge_oauth": True, "edge_mcp": True,
              "resource": "https://" + RESOURCE_HOST + "/relay/mcp", "issuer": ISSUER}
    with app(config) as child:
        path = "/.well-known/oauth-authorization-server"
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            status, body = eventually(lambda: request(EDGE, path, headers={"Host": "issuer.relay.internal"}), child)
            if status == 200:
                break
            time.sleep(0.15)
        assert status == 200 and json.loads(body)["issuer"] == ISSUER
        assert "relay:events" in json.loads(body)["scopes_supported"]
        assert not (CONFIG / "authplane.yaml").exists()
        status, jwks = request(EDGE, "/.well-known/jwks.json", headers={"Host": "issuer.relay.internal"})
        assert status == 200
        for hidden in ("/admin", "/admin/ui/", "/ready", "/oauth/introspect", "/oauth/register"):
            assert request(EDGE, hidden, headers={"Host": "issuer.relay.internal"})[0] == 404
        assert request(EDGE, path, headers={"Host": "unknown.relay.internal"})[0] == 404
        headers = {"Host": RESOURCE_HOST, "Authorization": "Bearer " + bearer,
                   "Content-Type": "application/json"}
        body = '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'
        assert request(EDGE, "/relay/mcp", method="POST", headers=headers, body=body)[0] == 200
        del headers["Authorization"]
        assert request(EDGE, "/relay/mcp", method="POST", headers=headers, body=body)[0] == 401
        refused(8080)
    files = [CONFIG / "authplane-generated" / name for name in ("authplane-admin-key", "authplane-session-secret")]
    first = [path.read_bytes() for path in files]
    assert first[0] != first[1] and all(len(value.strip()) == 64 for value in first)
    assert all(path.stat().st_mode & 0o777 == 0o600 for path in files)
    with app(config) as child:
        assert eventually(lambda: request(RELAY, "/mcp", method="POST"), child)[0] == 401
    assert [path.read_bytes() for path in files] == first
    print("PASS bundled AuthPlane without a config file, metadata/JWKS, authenticated MCP and generated secret persistence",
          flush=True)
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from jwt.algorithms import RSAAlgorithm
    account = {"name": "local-tester", "email": "tester@relay.internal", "enabled": True,
               "password": secrets.token_hex(18), "sources": ["ha"], "events": ["relay.source.v1"]}
    oauth_client = {"name": "chatgpt-web", "enabled": True, "remove": False,
                    "redirect_uris": ["https://chatgpt.example.invalid/connector/oauth/test"]}
    oauth = config | {"auth_mode": "oauth", "oauth_users": [account], "oauth_clients": [oauth_client]}
    explicit = {key: value for key, value in oauth.items() if key != "oauth_users"} | {
        "introspection_client_id": "fixture-client",
        "introspection_client_secret": secrets.token_hex(32),
        "oauth_grants": [{"subject": "existing-user", "sources": ["ha"],
                           "events": ["relay.source.v1"]}],
    }
    prior_generated_client = None
    with app(explicit) as child:
        assert eventually(lambda: request(RELAY, "/mcp", method="POST"), child)[0] == 401
    print("PASS automatic signing key and explicit OAuth grants with no PEM files", flush=True)

    private_path = CONFIG / "issuer-private.pem"
    public_path = CONFIG / "issuer-public.pem"
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = private.public_key()
    public_path.write_bytes(public.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))

    def rejected_pair(expected, level):
        (DATA / "options.json").write_text(json.dumps(explicit | {"log_level": level}), encoding="utf-8")
        failed = subprocess.run([sys.executable, "/relay/run.py"], capture_output=True, timeout=10)
        assert failed.returncode == 1
        assert re.search(rb"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z ERROR ", failed.stderr)
        assert expected in failed.stderr and b"BEGIN PRIVATE KEY" not in failed.stderr
        assert (b" DEBUG " in failed.stderr) == (level == "debug")

    rejected_pair(b"supply both issuer-private.pem and issuer-public.pem", "notice")
    private_path.write_bytes(private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                    serialization.NoEncryption()))
    private_path.chmod(0o600)
    os.chown(private_path, 1000, 1000)
    public_path.write_bytes(b"synthetic-invalid-pem")
    rejected_pair(b"provide readable unencrypted RSA private and public PEM files", "debug")
    unrelated = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    public_path.write_bytes(unrelated.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    rejected_pair(b"provide a matching RSA key pair", "debug")
    public_path.write_bytes(public.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    for _ in range(2):
        with app(explicit | {"log_level": "debug"}) as child:
            assert eventually(lambda: request(RELAY, "/mcp", method="POST"), child)[0] == 401
            status, body = request(EDGE, "/.well-known/jwks.json", headers={"Host": "issuer.relay.internal"})
            assert status == 200
            assert RSAAlgorithm.from_jwk(json.loads(body)["keys"][0]).public_numbers() == public.public_numbers()
    print("PASS missing/mismatched PEM rejection, paired key import across restart and log filtering", flush=True)
    admin_headers = {"Authorization": "Bearer " + first[0].decode().strip()}
    def accounts():
        status, body = request(9001, "/admin/users", headers=admin_headers)
        assert status == 200
        return json.loads(body)
    def login(password):
        class Form(HTMLParser):
            fields = {}
            def handle_starttag(self, tag, attrs):
                field = dict(attrs)
                if tag == "input" and field.get("type") == "hidden" and "name" in field:
                    self.fields[field["name"]] = field.get("value", "")
        with closing(HTTPConnection("127.0.0.1", EDGE, timeout=3)) as conn:
            headers = {"Host": "issuer.relay.internal"}
            conn.request("GET", "/login", headers=headers)
            response = conn.getresponse()
            assert response.status == 200
            form = Form()
            form.feed(response.read().decode())
            cookies = "; ".join(value.split(";", 1)[0] for name, value in response.getheaders()
                                if name.lower() == "set-cookie")
            fields = form.fields | {"email": account["email"], "password": password}
            conn.request("POST", "/login", urlencode(fields), headers | {
                "Origin": ISSUER, "Referer": ISSUER + "/login", "Cookie": cookies,
                "Content-Type": "application/x-www-form-urlencoded"})
            response = conn.getresponse()
            response.read()
            return response.status
    for _ in range(2):
        with app(oauth) as child:
            assert eventually(lambda: request(RELAY, "/mcp", method="POST"), child)[0] == 401
            generated_path = CONFIG / "authplane-generated" / "introspection-client.json"
            generated = json.loads(generated_path.read_text(encoding="utf-8"))
            assert generated_path.stat().st_mode & 0o777 == 0o600
            assert generated["issuer"] == ISSUER
            assert generated["resource"] == "https://" + RESOURCE_HOST + "/relay/mcp"
            assert generated["client_name"] == "event-relay-introspection"
            assert generated["binding_state"] == "active"
            if prior_generated_client is None:
                prior_generated_client = generated
            else:
                assert generated == prior_generated_client
            admin_headers = {"Authorization": "Bearer " + first[0].decode().strip()}
            client_status, client_body = request(9001, "/admin/clients", headers=admin_headers)
            assert client_status == 200
            clients = json.loads(client_body)
            if isinstance(clients, dict):
                clients = clients.get("clients", clients.get("items", clients.get("data", [])))
            assert sum(item.get("client_name", item.get("name")) == generated["client_name"]
                       and (item.get("client_id") or item.get("id")) == generated["client_id"]
                       for item in clients) == 1
            remote_client = next(item for item in clients
                                 if item.get("name") == generated["client_name"]
                                 and item.get("id") == generated["client_id"])
            assert remote_client["grant_types"] == ["client_credentials"]
            assert remote_client["token_endpoint_auth_method"] == "client_secret_basic"
            assert remote_client["scope"] == "relay:events" and remote_client["status"] == "active"
            policy_status, policy_body = request(
                9001, f"/admin/resources/{generated['resource_slug']}/policy/runtime/client-ids",
                headers=admin_headers)
            assert policy_status == 200 and generated["client_id"] in json.loads(policy_body)["client_ids"]
            auth = base64.b64encode(
                f"{generated['client_id']}:{generated['client_secret']}".encode("ascii")).decode("ascii")
            introspection_status, introspection_body = request(
                AUTH_PORT, "/oauth/introspect", method="POST",
                headers={"Authorization": "Basic " + auth,
                         "Content-Type": "application/x-www-form-urlencoded"},
                body=urlencode({"token": "invalid-synthetic-token", "token_type_hint": "access_token"}))
            assert introspection_status == 200 and json.loads(introspection_body)["active"] is False
            users = accounts()
            assert len(users) == 1 and users[0]["email"] == account["email"]
            assert login(account["password"]) == 303
            client_state_path = CONFIG / "authplane-generated" / "managed-oauth-clients.json"
            client_state = json.loads(client_state_path.read_text(encoding="utf-8"))
            managed_id = client_state["clients"]["chatgpt-web"]["client_id"]
            client_status, client_body = request(9001, "/admin/clients/" + managed_id, headers=admin_headers)
            assert client_status == 200
            managed_client = json.loads(client_body)
            assert re.fullmatch(r"Event Relay managed - chatgpt-web \[relay-[a-f0-9]{32}\]",
                                managed_client["name"])
            assert managed_client["registration_source"] == "admin"
            assert managed_client["token_endpoint_auth_method"] == "none"
            assert managed_client["grant_types"] == ["authorization_code"]
            assert managed_client["response_types"] == ["code"]
            assert managed_client["scope"] == "relay:events" and managed_client["status"] == "active"
            assert managed_client["redirect_uris"] == oauth_client["redirect_uris"]
            assert "client_secret" not in client_state_path.read_text(encoding="utf-8")
            if _ == 0:
                managed_client_id = managed_id
            else:
                assert managed_id == managed_client_id
            jwks_status, jwks_body = request(
                EDGE, "/.well-known/jwks.json", headers={"Host": "issuer.relay.internal"})
            assert jwks_status == 200
            current_jwks = json.loads(jwks_body)
            if _ == 0:
                old_subject = users[0]["id"]
                verify_authplane_admin_cli()
                print("PASS bundled AuthPlane CLI creates a synthetic confidential client and binds it to the matching resource",
                      flush=True)
                jwks_before_restart = current_jwks
            else:
                assert current_jwks == jwks_before_restart
                assert users[0]["id"] == old_subject
                assert login(account["password"]) == 303
    print("PASS automatic private introspection client creation, exact resource binding, authentication and restart reuse",
          flush=True)
    changed_client = oauth_client | {
        "redirect_uris": ["https://chatgpt.example.invalid/connector/oauth/next"]}
    with app(oauth | {"oauth_clients": [changed_client]}) as child:
        assert eventually(lambda: request(RELAY, "/mcp", method="POST"), child)[0] == 401
        status, body = request(9001, "/admin/clients/" + managed_client_id, headers=admin_headers)
        assert status == 200 and json.loads(body)["redirect_uris"] == changed_client["redirect_uris"]
    with app(oauth | {"oauth_clients": [changed_client | {"enabled": False}]}) as child:
        assert eventually(lambda: request(RELAY, "/mcp", method="POST"), child)[0] == 401
        status, body = request(9001, "/admin/clients/" + managed_client_id, headers=admin_headers)
        assert status == 200 and json.loads(body)["status"] == "suspended"
    with app(oauth | {"oauth_clients": [changed_client]}) as child:
        assert eventually(lambda: request(RELAY, "/mcp", method="POST"), child)[0] == 401
        status, body = request(9001, "/admin/clients/" + managed_client_id, headers=admin_headers)
        assert status == 200 and json.loads(body)["status"] == "active"
    removal = changed_client | {"enabled": False, "remove": True, "redirect_uris": []}
    with app(oauth | {"oauth_clients": [removal]}) as child:
        assert eventually(lambda: request(RELAY, "/mcp", method="POST"), child)[0] == 401
        status, _ = request(9001, "/admin/clients/" + managed_client_id, headers=admin_headers)
        assert status == 404
    print("PASS managed public OAuth client create, update, suspend, reactivate and non-forced removal",
          flush=True)
    old_subject = users[0]["id"]
    rotated = account | {"password": secrets.token_hex(18)}
    with app(oauth | {"oauth_users": [rotated], "authplane_admin_ui": True}) as child:
        assert eventually(lambda: request(RELAY, "/mcp", method="POST"), child)[0] == 401
        users = accounts()
        by_id = {user["id"]: user for user in users}
        assert len(users) == 2 and by_id[old_subject]["status"] == "disabled"
        assert login(rotated["password"]) == 303 and login(account["password"]) == 422
    with app(oauth | {"oauth_users": [rotated | {"enabled": False}]}) as child:
        assert eventually(lambda: request(RELAY, "/mcp", method="POST"), child)[0] == 401
        assert all(user["status"] == "disabled" for user in accounts())
        assert login(rotated["password"]) == 422
    print("PASS YAML user provisioning, stable restart, password rotation and disabled login", flush=True)
    inline_token = secrets.token_hex(32)
    grants = [
        {"owner": "ha-owner", "token_file": "relay-bearer", "sources": ["ha"],
         "events": ["relay.source.v1"]},
        {"owner": "session-owner", "token": inline_token, "sources": ["coding"],
         "events": ["session.finished"]},
    ]
    with app({"auth_mode": "scoped_bearer", "bearer_grants": grants}) as child:
        for token, name in ((bearer, "relay.source.v1"), (inline_token, "session.finished")):
            headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
            body = '{"jsonrpc":"2.0","id":1,"method":"events/list","params":{}}'
            status, response = eventually(
                lambda: request(RELAY, "/mcp", method="POST", headers=headers, body=body), child)
            assert status == 200 and [event["name"] for event in json.loads(response)["result"]["events"]] == [name]
    print("PASS structured inline and file bearer grants through app startup", flush=True)
    with app({"auth_mode": "oauth"}) as child:
        assert child.wait(timeout=5) != 0
    print("PASS incomplete OAuth configuration fails closed", flush=True)


if __name__ == "__main__":
    main()
