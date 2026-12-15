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
    assert Path("/usr/local/bin/tunnel-client").is_file() == ("--repository" not in sys.argv)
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
