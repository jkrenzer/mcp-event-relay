"""Start the verified AuthPlane binary in the disposable Linux fixture."""
import base64
from contextlib import contextmanager
import hashlib
from html.parser import HTMLParser
from http.client import HTTPConnection, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
import tempfile
from threading import Thread
import time
from urllib.parse import parse_qs, urlencode, urlsplit

ISSUER = "https://127.0.0.1:9443"


class LoopbackProxy(BaseHTTPRequestHandler):
    def do_GET(self):
        self.forward()

    def do_POST(self):
        self.forward()

    def forward(self):
        paths = {"/ready", "/.well-known/oauth-authorization-server", "/.well-known/jwks.json",
                 "/login", "/consent", "/oauth/authorize", "/oauth/token", "/oauth/introspect"}
        if urlsplit(self.path).path not in paths or not self.path.startswith("/"):
            self.send_error(404)
            return
        lengths = self.headers.get_all("Content-Length", [])
        if (len(lengths) > 1 or self.headers.get_all("Transfer-Encoding")
                or (lengths and (len(lengths[0]) > 5 or not lengths[0].isascii()
                                 or not lengths[0].isdecimal()))):
            self.send_error(400)
            return
        size = int(lengths[0]) if lengths else 0
        if not 0 <= size <= 16384:
            self.send_error(413)
            return
        body = self.rfile.read(size)
        if len(body) != size or not self.authorize_forward(body):
            self.send_error(400)
            return
        headers = {key: self.headers[key] for key in
                   ("Cookie", "Content-Type", "Authorization", "Origin", "Referer") if key in self.headers}
        headers.update({"Host": "127.0.0.1:9443", "X-Forwarded-Proto": "https"})
        upstream = HTTPConnection("127.0.0.1", 9000, timeout=4)
        try:
            upstream.request(self.command, self.path, body, headers)
            response = upstream.getresponse()
            body = response.read(65537)
        except OSError:
            self.send_error(503)
            return
        finally:
            upstream.close()
        if len(body) > 65536:
            self.send_error(502)
            return
        self.send_response(response.status)
        for key, value in response.getheaders():
            if key.lower() in {"content-type", "location", "set-cookie"}:
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def authorize_forward(self, body):
        return True

    def log_message(self, *_):
        pass


@contextmanager
def tls_gateway(directory):
    cert = directory / "fixture.pem"
    key = directory / "fixture.key"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
         "-keyout", str(key), "-out", str(cert)],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15,
    )
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(cert, key)
    with ThreadingHTTPServer(("127.0.0.1", 9443), LoopbackProxy) as server:
        server.socket = server_context.wrap_socket(server.socket, server_side=True)
        worker = Thread(target=server.serve_forever)
        worker.start()
        try:
            yield ssl.create_default_context(cafile=str(cert))
        finally:
            server.shutdown()
            worker.join()


def get_json(path, context):
    connection = HTTPSConnection("127.0.0.1", 9443, context=context, timeout=2)
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        if response.status != 200:
            raise OSError("fixture readiness request failed")
        return json.loads(response.read(32768))
    finally:
        connection.close()


def provision(admin_key):
    def create(path, payload):
        connection = HTTPConnection("127.0.0.1", 9001, timeout=5)
        try:
            connection.request("POST", "/admin/" + path, json.dumps(payload), {
                "Authorization": "Bearer " + admin_key,
                "Content-Type": "application/json",
            })
            response = connection.getresponse()
            body = json.loads(response.read(32768))
            if response.status != 201:
                error = body.get("error")
                code = error if isinstance(error, str) and error.isidentifier() else "unclassified"
                raise SystemExit(f"admin provisioning {path}: HTTP {response.status}, {code}")
            return body
        finally:
            connection.close()

    redirect = "https://client.fixture.invalid/callback"
    browser = create("clients", {
        "client_name": "Fixture browser", "redirect_uris": [redirect],
        "grant_types": ["authorization_code"], "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    })
    introspector = create("clients", {
        "client_name": "Fixture introspector", "redirect_uris": [],
        "grant_types": ["client_credentials"], "response_types": [],
        "token_endpoint_auth_method": "client_secret_basic",
    })
    if browser["client_id"] == introspector["client_id"] or not introspector["client_secret"]:
        raise SystemExit("fixture client identity mismatch")
    for slug, bindings in (("relay", [introspector["client_id"]]), ("other", [])):
        resource = f"https://{slug}.fixture.invalid/mcp"
        result = create("resources", {
            "slug": slug, "uri": resource, "backend_kind": "mint", "display_name": slug,
            "scopes": [{"name": "relay:events", "description": "Fixture events"}],
            "policy": {"runtime": {"client_ids": bindings}},
        })
        if result["uri"] != resource or (result["policy"]["runtime"].get("client_ids") or []) != bindings:
            raise SystemExit("fixture resource binding mismatch")
    password = secrets.token_hex(24)
    user = create("users", {"email": "owner@fixture.invalid", "name": "Fixture owner",
                     "password": password, "role": "user"})
    print("PASS two synthetic resources, explicit introspection binding, clients and local user")
    return browser, introspector, password, user["id"]


class BrowserForm(HTMLParser):
    def __init__(self, html, action):
        super().__init__()
        self.action = action
        self.fields = {}
        self.approve = {}
        self.offered_scope = False
        self.inside = False
        self.feed(html.decode())

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == "form":
            self.inside = values.get("action", "") in ("", self.action)
        if tag == "input" and self.inside and values.get("type") == "hidden" and "name" in values:
            self.fields[values["name"]] = values.get("value", "")
        if self.inside and tag in ("input", "button") and "name" in values:
            if values["name"] == "scopes" and values.get("value") == "relay:events":
                self.offered_scope = True
            if values.get("value", "").lower() in {"allow", "approve", "accept", "grant", "yes", "true"}:
                self.approve[values["name"]] = values["value"]

    def handle_endtag(self, tag):
        if tag == "form":
            self.inside = False


def verify_token(token, resource, jwks, directory, *, inspect_audience=False):
    def decode(value):
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))

    def der(tag, value):
        size = len(value)
        length = bytes([size]) if size < 128 else size.to_bytes((size.bit_length() + 7) // 8, "big")
        return bytes([tag]) + (b"" if size < 128 else bytes([128 + len(length)])) + length + value

    header, payload, signature = token.split(".")
    protected = json.loads(decode(header))
    keys = [key for key in jwks["keys"] if key.get("kid") == protected.get("kid")]
    if protected.get("alg") != "RS256" or len(keys) != 1 or keys[0].get("kty") != "RSA":
        raise SystemExit("fixture token signing key mismatch")
    rsa = b""
    for field in ("n", "e"):
        number = decode(keys[0][field])
        rsa += der(2, (b"\x00" if number[0] & 128 else b"") + number)
    # DER SubjectPublicKeyInfo with rsaEncryption OID.
    key = der(48, bytes.fromhex("300d06092a864886f70d0101010500") + der(3, b"\x00" + der(48, rsa)))
    for filename, data in (("public.der", key), ("token.sig", decode(signature)),
                           ("token.input", (header + "." + payload).encode("ascii"))):
        (directory / filename).write_bytes(data)
    outcome = subprocess.run(
        ["openssl", "dgst", "-sha256", "-keyform", "DER", "-verify", "public.der",
         "-signature", "token.sig", "token.input"],
        cwd=directory, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5,
    )
    if outcome.returncode:
        raise SystemExit("fixture token signature did not verify")
    claims = json.loads(decode(payload))
    if inspect_audience:
        return claims
    now = int(time.time())
    issued, expiry = claims.get("iat"), claims.get("exp")
    if (claims.get("iss") != ISSUER or claims.get("aud") not in (resource, [resource])
            or claims.get("scope") != "relay:events" or not claims.get("sub")
            or type(issued) is not int or type(expiry) is not int
            or not issued <= now < expiry <= issued + 600):
        raise SystemExit("signed fixture token claims mismatch")
    return claims


def exchange(context, directory, browser, introspector, password, owner, *, relay_http=False):
    cookies = {}

    def request(path, fields=None, basic=None):
        target = urlsplit(path)
        if target.netloc and (target.scheme, target.netloc) != ("https", "127.0.0.1:9443"):
            raise SystemExit("fixture refused non-loopback redirect")
        local_path = target.path + ("?" + target.query if target.query else "")
        headers = {"Cookie": "; ".join(cookies.values())}
        payload = None
        if fields is not None:
            payload = urlencode(fields, doseq=True)
            headers.update({"Content-Type": "application/x-www-form-urlencoded", "Origin": ISSUER,
                            "Referer": ISSUER + target.path})
        if basic:
            headers["Authorization"] = "Basic " + base64.b64encode(basic.encode()).decode()
        connection = HTTPSConnection("127.0.0.1", 9443, context=context, timeout=7)
        try:
            connection.request("POST" if fields is not None else "GET", local_path, payload, headers)
            response = connection.getresponse()
            for key, value in response.getheaders():
                if key.lower() == "set-cookie":
                    cookie = value.split(";", 1)[0]
                    cookies[cookie.split("=", 1)[0]] = cookie
            return response.status, response.getheader("Location"), response.read(65536)
        finally:
            connection.close()

    redirect = "https://client.fixture.invalid/callback"
    tokens = {}
    jwks = get_json("/.well-known/jwks.json", context)
    verified = {}
    refusal_failed = False
    scenarios = (("relay", "ok"),) if relay_http else (
        ("relay", "ok"), ("other", "ok"), ("relay", "wrong-verifier"),
        ("relay", "wrong-resource"), ("relay", "two-resources"),
    )
    for slug, scenario in scenarios:
        resource = f"https://{slug}.fixture.invalid/mcp"
        verifier = secrets.token_urlsafe(40)
        nonce = secrets.token_urlsafe(20)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        fields = {"client_id": browser["client_id"], "redirect_uri": redirect, "resource": resource}
        authorization_fields = fields
        if scenario == "two-resources":
            authorization_fields = fields | {"resource": [resource, "https://other.fixture.invalid/mcp"]}
        status, location, page = request("/oauth/authorize?" + urlencode(authorization_fields | {
            "response_type": "code", "scope": "relay:events", "state": nonce,
            "code_challenge": challenge, "code_challenge_method": "S256",
        }, doseq=True))
        if scenario == "two-resources" and (
            status == 400 or (location and location.startswith(redirect + "?")
                              and "error" in parse_qs(urlsplit(location).query))
        ):
            print("PASS multiple resources refused at authorization")
            continue
        stage = "authorize"
        for _ in range(8):
            if location and location.startswith(redirect + "?"):
                break
            if location and status in (302, 303):
                path = urlsplit(location).path
                stage = path if path in ("/login", "/consent", "/oauth/authorize") else "redirect"
                status, location, page = request(location)
                if status == 200 and path in ("/login", "/consent"):
                    form = BrowserForm(page, path)
                    if path == "/login":
                        fields_for_page = {"email": "owner@fixture.invalid", "password": password}
                    else:
                        if not form.offered_scope or not form.approve:
                            raise SystemExit("fixture consent does not offer Relay scope and approval")
                        fields_for_page = form.approve | {"scopes": "relay:events"}
                    stage = path + " POST"
                    status, location, page = request(path, form.fields | fields_for_page)
                continue
            markers = ("invalid_scope", "invalid_target", "invalid_request", "unknown resource",
                       "redirect_uri", "resource", "scope", "client", "pkce", "csrf", "decision", "origin", "invalid", "expired", "missing")
            observed = [marker for marker in markers if marker.encode() in page.lower()]
            raise SystemExit(f"{slug} authorization stopped at HTTP {status}, stage={stage}, bytes={len(page)}, markers={observed}")
        else:
            raise SystemExit(f"{slug} exceeded fixture redirect limit")
        params = parse_qs(urlsplit(location).query)
        if params.get("iss") != [ISSUER] or params.get("state") != [nonce] or len(params.get("code", [])) != 1:
            raise SystemExit(f"{slug} authorization response did not contain exact issuer, state and code")
        token_fields = authorization_fields
        if scenario == "wrong-resource":
            token_fields = fields | {"resource": "https://other.fixture.invalid/mcp"}
        status, _, raw = request("/oauth/token", token_fields | {
            "grant_type": "authorization_code", "code": params["code"][0], "code_verifier": secrets.token_urlsafe(40) if scenario == "wrong-verifier" else verifier,
        })
        if scenario == "two-resources" and status == 200:
            claims = verify_token(json.loads(raw)["access_token"], resource, jwks, directory,
                                  inspect_audience=True)
            audience = claims.get("aud")
            if audience in (resource, [resource]):
                print("FAIL repeated resource accepted: signed audience is Relay only")
            elif type(audience) is list and set(audience) == {resource, "https://other.fixture.invalid/mcp"}:
                print("FAIL repeated resource accepted: signed audience contains both resources")
            else:
                print("FAIL repeated resource accepted: unexpected signed audience")
            refusal_failed = True
            continue
        if scenario != "ok":
            if status != 400 or not json.loads(raw).get("error") or "access_token" in json.loads(raw):
                raise SystemExit(f"{scenario} token exchange did not reject as expected: HTTP {status}")
            print(f"PASS {scenario} token exchange refusal")
            continue
        if status != 200:
            raise SystemExit(f"{slug} token exchange returned HTTP {status}")
        tokens[slug] = json.loads(raw)["access_token"]
        verified[slug] = verify_token(tokens[slug], resource, jwks, directory)
        print(f"PASS {slug} S256 token exchange and signed issuer, full audience, scope and lifetime")
    if relay_http:
        from tools.authplane_relay_http import check_relay_http
        check_relay_http(context, ISSUER, jwks, introspector, owner, tokens["relay"])
        return
    basic = introspector["client_id"] + ":" + introspector["client_secret"]
    for slug, token in tokens.items():
        status, _, raw = request("/oauth/introspect", {"token": token, "token_type_hint": "access_token"}, basic)
        claims = json.loads(raw)
        if status != 200 or claims.get("active") is not (slug == "relay"):
            raise SystemExit(f"{slug} introspection status or activity mismatch: HTTP {status}")
        if slug == "relay" and (claims.get("iss") != ISSUER
                               or claims.get("aud") != "https://relay.fixture.invalid/mcp"
                               or claims.get("scope") != "relay:events"
                               or any(claims.get(key) != verified[slug][key] for key in ("sub", "iat", "exp"))):
            raise SystemExit("Relay introspection claims mismatch")
    print("PASS Relay introspection and foreign-resource inactivity")
    if refusal_failed:
        raise SystemExit(1)


def run(binary, *, relay_http=False, metadata_only=False):
    if set(os.listdir("/sys/class/net")) != {"lo"}:
        raise SystemExit("fixture requires a loopback-only network namespace")
    with tempfile.TemporaryDirectory(prefix="authplane-fixture-") as name:
        work = Path(name)
        env = {
            "PATH": os.defpath,
            "HOME": str(work),
            "AUTHPLANE_SERVER_ADDRESS": "127.0.0.1:9000",
            "AUTHPLANE_SERVER_ISSUER": ISSUER,
            "AUTHPLANE_ADMIN_ADDRESS": "127.0.0.1:9001",
            "AUTHPLANE_ADMIN_API_KEY": secrets.token_hex(32),
            "AUTHPLANE_SESSION_SECRET": secrets.token_hex(32),
            "AUTHPLANE_SESSION_SECURE": "true",
            "AUTHPLANE_STORAGE_DRIVER": "sqlite",
            "AUTHPLANE_STORAGE_SQLITE_PATH": str(work / "fixture.sqlite"),
            "AUTHPLANE_SIGNING_ALGORITHM": "RS256",
            "AUTHPLANE_DCR_DEFAULT_TOKEN_EXPIRY": "2m",
            "AUTHPLANE_SIGNING_KEY_PATH": str(work / "signing.pem"),
            "AUTHPLANE_DCR_MODE": "admin_only",
            "AUTHPLANE_CIMD_ENABLED": "false",
            "AUTHPLANE_TOKEN_EXCHANGE_ENABLED": "false",
            "AUTHPLANE_XAA_ENABLED": "false",
        }
        with tls_gateway(work) as context, (work / "provider.log").open("wb") as log:
            process = subprocess.Popen([binary, "serve"], cwd=work, env=env,
                                       stdout=log, stderr=subprocess.STDOUT)
            try:
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline and process.poll() is None:
                    try:
                        get_json("/ready", context)
                        break
                    except OSError:
                        time.sleep(0.2)
                else:
                    # Report only fixed diagnostic categories from ephemeral logs.
                    output = (work / "provider.log").read_bytes()[-4096:].lower()
                    kinds = [name for name in ("sqlite", "issuer", "secret", "permission", "config")
                             if name.encode() in output]
                    raise SystemExit(f"provider readiness failed: exit={process.poll()} categories={kinds}")
                metadata = get_json("/.well-known/oauth-authorization-server", context)
                if metadata["issuer"] != ISSUER or not (work / "fixture.sqlite").is_file():
                    raise SystemExit("fixture issuer or SQLite path mismatch")
                if "S256" not in metadata["code_challenge_methods_supported"]:
                    raise SystemExit("provider metadata does not advertise S256")
                print("PASS loopback TLS, AuthPlane readiness, SQLite, exact issuer and advertised S256")
                actors = provision(env["AUTHPLANE_ADMIN_API_KEY"])
                for _ in range(34):
                    metadata = get_json("/.well-known/oauth-authorization-server", context)
                    if "relay:events" in metadata.get("scopes_supported", []):
                        break
                    time.sleep(1)
                else:
                    raise SystemExit("fixture scope missing from discovery after SQLite cache refresh")
                if metadata_only:
                    from event_relay.introspection import check_provider
                    from tools.authplane_relay_http import verifier_from_jwks

                    endpoints = check_provider(metadata, ISSUER, mode="provided", approved_origins=set())
                    if endpoints != {
                        "authorization_endpoint": ISSUER + "/oauth/authorize",
                        "token_endpoint": ISSUER + "/oauth/token",
                        "introspection_endpoint": ISSUER + "/oauth/introspect",
                    } or metadata.get("jwks_uri") != ISSUER + "/.well-known/jwks.json":
                        raise SystemExit("fixture OAuth metadata routes did not match")
                    verifier_from_jwks(get_json("/.well-known/jwks.json", context))
                    print("PASS trusted HTTPS issuer metadata and RSA JWKS accepted by Relay")
                else:
                    exchange(context, work, *actors, relay_http=relay_http)
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)


if __name__ == "__main__":
    mode = sys.argv[2:]
    if len(sys.argv) < 2 or mode not in ([], ["--relay-http"], ["--metadata-only"]):
        raise SystemExit("usage: authplane_loopback_fixture BINARY [--relay-http|--metadata-only]")
    run(str(Path(sys.argv[1]).resolve(strict=True)), relay_http=mode == ["--relay-http"],
        metadata_only=mode == ["--metadata-only"])
