"""Optional fixed-route HTTP edge behind an operator-managed HTTPS proxy."""
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import logging
import re
from threading import Thread
from urllib.parse import urlsplit

from event_relay.oauth_tunnel_discovery import METADATA, reviewed_url

OAUTH_ROUTES = {
    "/.well-known/oauth-authorization-server": {"GET"},
    "/.well-known/jwks.json": {"GET"},
    "/oauth/authorize": {"GET"},
    "/login": {"GET", "POST"},
    "/consent": {"GET", "POST"},
    "/oauth/token": {"POST"},
}
MAX_BODY = 65_536
MAX_RESPONSE = 262_144
LOG = logging.getLogger("relay")
HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})


def _http_method(value):
    return value.upper() if type(value) is str and value.upper() in HTTP_METHODS else "OTHER"


def routes(config):
    result = {}
    for source in config.get("webhook_inputs", []):
        path = "/webhooks/" + source["name"]
        result[("*", path)] = (8765, path, {"POST"})
    if config["edge_oauth"]:
        issuer = reviewed_url(config["issuer"])
        for path, methods in OAUTH_ROUTES.items():
            result[(issuer.netloc, path)] = (9000, path, methods)
    if config["edge_mcp"]:
        resource = reviewed_url(config["resource"])
        paths = {resource.path: (8765, "/mcp", {"POST"}),
                 METADATA + resource.path.rstrip("/"): (
                     8765, METADATA + resource.path.rstrip("/"), {"GET"})}
        for path, target in paths.items():
            key = (resource.netloc, path)
            if key in result:
                raise ValueError("issuer and MCP routes overlap")
            result[key] = target
    return result


def start_edge(cleanup, config):
    targets = routes(config)

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(3)
            super().setup()

        def log_message(self, *_):
            pass

        def parse_request(self):
            parsed = super().parse_request()
            if parsed:
                LOG.debug("[Edge] incoming HTTP request method=%s", _http_method(self.command))
            else:
                LOG.debug("[Edge] incoming HTTP request rejected: stage=request_parse")
            return parsed

        def do_GET(self):
            self.forward()

        def do_POST(self):
            self.forward()

        def forward(self):
            try:
                url = urlsplit(self.path)
            except ValueError:
                LOG.debug("[Edge] request rejected: stage=target_parse status=400")
                self.send_error(400)
                return
            hosts = self.headers.get_all("Host", [])
            match = (targets.get((hosts[0], url.path)) or targets.get(("*", url.path))) if len(hosts) == 1 else None
            LOG.debug("[Edge] request routed method=%s route=%s",
                      _http_method(self.command), match[1] if match else "unmatched")
            if (not match or url.scheme or url.netloc or url.fragment
                    or self.command not in match[2] or len(self.path) > 8192):
                self.send_error(404)
                return
            lengths = self.headers.get_all("Content-Length", [])
            if (self.headers.get_all("Transfer-Encoding") or len(lengths) > 1
                    or lengths and not re.fullmatch(r"[0-9]{1,6}", lengths[0])):
                self.send_error(400)
                return
            size = int(lengths[0]) if lengths else 0
            if size > MAX_BODY:
                self.send_error(413)
                return
            body = self.rfile.read(size)
            if len(body) != size:
                self.send_error(400)
                return
            headers = {"Host": hosts[0], "X-Forwarded-Proto": "https"}
            for name in ("Authorization", "Accept", "Content-Type", "Cookie", "Origin", "Referer",
                         "webhook-id", "webhook-timestamp", "webhook-signature"):
                values = self.headers.get_all(name, [])
                if len(values) > 1:
                    self.send_error(400)
                    return
                if values:
                    headers[name] = values[0]
            port, path, _ = match
            target = path + ("?" + url.query if url.query else "")
            connection = HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                connection.request(self.command, target, body, headers)
                with connection.getresponse() as response:
                    response_body = response.read(MAX_RESPONSE + 1)
                    if len(response_body) > MAX_RESPONSE:
                        raise OSError("edge upstream body too large")
                    status, reply_headers = response.status, response.getheaders()
            except (OSError, HTTPException):
                self.send_error(502)
                return
            finally:
                connection.close()
            self.send_response(status)
            for name, value in reply_headers:
                if name.lower() in {"content-type", "location", "set-cookie", "www-authenticate",
                                    "content-security-policy", "cache-control", "referrer-policy"}:
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(response_body)))
            self.end_headers()
            self.wfile.write(response_body)

    edge = cleanup.enter_context(ThreadingHTTPServer(("0.0.0.0", 8766), Handler))
    worker = Thread(target=edge.serve_forever, daemon=True)
    worker.start()
    cleanup.callback(worker.join, 4)
    cleanup.callback(edge.shutdown)
