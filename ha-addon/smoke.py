"""Local Docker smoke for the app entrypoint. Uses only synthetic data."""
from contextlib import contextmanager, closing
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time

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
    make_secret("authplane-admin-key")
    make_secret("authplane-session-secret")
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
        assert request(EDGE, "/.well-known/jwks.json", headers={"Host": "issuer.relay.internal"})[0] == 200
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
    print("PASS opt-in AuthPlane metadata/JWKS and authenticated prefixed MCP on isolated edge", flush=True)
    with app({"auth_mode": "oauth"}) as child:
        assert child.wait(timeout=5) != 0
    print("PASS incomplete OAuth configuration fails closed", flush=True)


if __name__ == "__main__":
    main()
