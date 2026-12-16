"""Local Docker smoke for the app entrypoint. Uses only synthetic data."""
from contextlib import contextmanager, closing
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
    oauth = config | {"auth_mode": "oauth", "oauth_users": [account],
                      "introspection_client_id": "fixture-client",
                      "introspection_client_secret": secrets.token_hex(32)}
    explicit = {key: value for key, value in oauth.items() if key != "oauth_users"}
    explicit["oauth_grants"] = [{"subject": "existing-user", "sources": ["ha"],
                                 "events": ["relay.source.v1"]}]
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
            users = accounts()
            assert len(users) == 1 and users[0]["email"] == account["email"]
            assert login(account["password"]) == 303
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
