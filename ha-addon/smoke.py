"""Local Docker smoke for the app entrypoint. Uses only synthetic data."""
from contextlib import contextmanager, closing
from http.client import HTTPConnection
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time
from urllib.parse import urlencode

DATA = Path("/data")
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
        (DATA / name).write_text(value, encoding="ascii")
        return value

    bearer = make_secret("relay-bearer")
    (DATA / "authplane.yaml").write_text("{}\n", encoding="ascii")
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
    private = DATA / "authplane-private"
    files = [private / name for name in ("authplane-admin-key", "authplane-session-secret")]
    first = [path.read_bytes() for path in files]
    assert first[0] != first[1] and all(len(value.strip()) == 64 for value in first)
    assert all(path.stat().st_mode & 0o777 == 0o600 for path in files)
    with app(config) as child:
        assert eventually(lambda: request(RELAY, "/mcp", method="POST"), child)[0] == 401
    assert [path.read_bytes() for path in files] == first
    print("PASS opt-in AuthPlane metadata/JWKS, authenticated MCP and generated secrets retained on restart",
          flush=True)
    from cryptography.hazmat.primitives import serialization
    from jwt.algorithms import RSAAlgorithm
    public = RSAAlgorithm.from_jwk(json.loads(jwks)["keys"][0])
    (DATA / "issuer-public.pem").write_bytes(public.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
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
    print("PASS fresh instance with explicit OAuth grants and no managed users", flush=True)

    pem_path = DATA / "issuer-public.pem"
    public_pem = pem_path.read_bytes()
    pem_path.unlink()
    with app(explicit) as child:
        assert eventually(lambda: request(RELAY, "/mcp", method="POST"), child)[0] == 401
        assert not pem_path.exists()
    print("PASS automatic signing key from bundled AuthPlane without creating a PEM", flush=True)

    pem_path.write_bytes(b"synthetic-invalid-pem")
    (DATA / "options.json").write_text(json.dumps(explicit), encoding="utf-8")
    failed = subprocess.run([sys.executable, "/relay/run.py"], capture_output=True, timeout=10)
    assert failed.returncode == 1
    assert b"must contain the matching AuthPlane RSA public key" in failed.stderr
    assert b"synthetic-invalid-pem" not in failed.stderr
    pem_path.write_bytes(public_pem)
    print("PASS explicit PEM overrides JWKS and an invalid pin fails closed", flush=True)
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
