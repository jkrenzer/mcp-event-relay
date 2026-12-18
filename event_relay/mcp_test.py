"""Stateless HTTP pilot for one synthetic principal. Outbound I/O is injected."""
import base64
import binascii
import hashlib
import hmac
import json
import logging
import re
import secrets
import sqlite3
import time
from time import monotonic
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlsplit

from .callback_policy import CallbackFailure, CallbackPolicy
from .core import MAX_BODY, NAME, Rejected, SessionFinished, load_object
from .oauth import Principal
from .scoped_bearer import ScopedBearer
from .sources import redact

VERSION = "2025-03-26"
EVENT = "session.finished"
SOURCE_EVENT = "relay.source.v1"
MAX_DELIVERED_PER_SUBSCRIPTION = 128
LOG = logging.getLogger("relay")
ID_SCHEMA = {"type": "string", "minLength": 1, "maxLength": 64,
             "pattern": "^[A-Za-z0-9][A-Za-z0-9_.-]*$"}


def schema(**fields):
    return {"type": "object", "properties": fields, "required": list(fields),
            "additionalProperties": False}


def _safe_log_atom(value, *, limit=96):
    if type(value) is not str:
        return "unknown"
    return "".join(char if char.isascii() and (char.isalnum() or char in "._/- ()") else "?"
                   for char in value[:limit]) or "unknown"


MCP_METHODS = frozenset({"initialize", "notifications/initialized", "tools/list", "tools/call",
                         "events/list", "events/subscribe", "events/unsubscribe", "ping"})
HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
DNS_HOST = re.compile(
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*\Z",
    re.ASCII,
)
OPENAI_EVENTS_HOST = "connectors.api.openai.com"
OPENAI_EVENTS_PATH = "/webhook/mcp-events/"


def _rpc_method(value):
    return value if type(value) is str and value in MCP_METHODS else "other"


def _http_method(value):
    return value.upper() if type(value) is str and value.upper() in HTTP_METHODS else "OTHER"


def _agent_label(value):
    if type(value) is not str or len(value) > 256:
        return "other"
    product = value.split("/", 1)[0].strip().lower()
    return product if product in ("openai-mcp", "chatgpt") else "other"


def _callback_allowlist_hint(url):
    """Return a validated origin and only the verified OpenAI events prefix."""
    try:
        if (type(url) is not str or len(url) > 2048
                or any(ord(char) <= 0x20 or ord(char) == 0x7f for char in url)):
            return "unknown", "unknown"
        parsed = urlsplit(url)
        host = parsed.hostname
        port = parsed.port
        if (parsed.scheme != "https" or not host or not host.isascii() or len(host) > 253
                or parsed.username is not None or parsed.password is not None
                or port not in (None, 443) or parsed.fragment or not DNS_HOST.fullmatch(host)):
            return "unknown", "unknown"
        host = host.lower()
        origin = f"https://{host}"
        if host == OPENAI_EVENTS_HOST and parsed.path.startswith(OPENAI_EVENTS_PATH):
            tail = parsed.path[len(OPENAI_EVENTS_PATH):]
            segments = tail.split("/")
            if tail and all(segment not in ("", ".", "..")
                            and re.fullmatch(r"[A-Za-z0-9._~-]+", segment) for segment in segments):
                return origin, origin + OPENAI_EVENTS_PATH + "*"
        return origin, "<redacted; review callback path privately>"
    except (TypeError, ValueError):
        return "unknown", "unknown"


def _validate_request_meta(params):
    """Strip bounded MCP request metadata; callers must not use it as authority."""
    if "_meta" not in params:
        return params, None
    meta = params["_meta"]
    if (type(meta) is not dict or len(meta) > 16
            or any(type(key) is not str or not 1 <= len(key) <= 128 for key in meta)):
        raise Rejected(-32602, reason="invalid_request_metadata")
    return {key: value for key, value in params.items() if key != "_meta"}, meta


def _client_hint(meta):
    """Reduce untrusted client metadata to a small, non-identifying product label."""
    if type(meta) is not dict:
        return "unknown"
    value = meta.get("openai/userAgent")
    return _agent_label(value)


class EventEndpoint:
    def __init__(self, path, token=None, *, oauth=None, approved_url=None, approved_urls=(),
                 callback_transport=None):
        if oauth is None and (type(token) is not bytes or len(token) < 32 or not token.isascii()):
            raise ValueError("invalid test bearer credential")
        if oauth is not None and token is not None:
            raise ValueError("OAuth cannot fall back to the fixture bearer")
        self.token = token
        self.oauth = oauth
        self.approved_url = approved_url
        self._callback_policy = (CallbackPolicy(approved_url, approved_urls=approved_urls,
                                                resolve=None, send=None)
                                 if approved_url is not None or approved_urls else None)
        self._callback_transport = callback_transport
        self.db = sqlite3.connect(path)
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS subscriptions
              (id TEXT PRIMARY KEY, source TEXT, url TEXT, secret BLOB, expires INTEGER);
            CREATE TABLE IF NOT EXISTS delivered
              (subscription TEXT, event TEXT, PRIMARY KEY(subscription, event));
            CREATE TABLE IF NOT EXISTS subscription_context
              (subscription TEXT PRIMARY KEY, text TEXT NOT NULL);
        """)
        if "owner" not in {row[1] for row in self.db.execute("PRAGMA table_info(subscriptions)")}:
            with self.db:
                self.db.execute("ALTER TABLE subscriptions ADD COLUMN owner TEXT NOT NULL DEFAULT 'synthetic'")
        if "kind" not in {row[1] for row in self.db.execute("PRAGMA table_info(subscriptions)")}:
            with self.db:
                self.db.execute("ALTER TABLE subscriptions ADD COLUMN kind TEXT NOT NULL DEFAULT 'session.finished'")

    def list_subscriptions(self, principal):
        rows = self.db.execute(
            "SELECT id,source,expires,kind,text FROM subscriptions "
            "LEFT JOIN subscription_context ON subscription=id "
            "WHERE owner=? AND expires>? ORDER BY id",
            (principal.owner, int(time.time())),
        )
        return [{"id": sid, "source": source, "expires": expiry, "name": kind, "context": context}
                for sid, source, expiry, kind, context in rows
                if principal.allows(kind, source)]

    def remove_unapproved_callbacks(self):
        rows = self.db.execute("SELECT id,owner,url FROM subscriptions").fetchall()
        for sid, owner, url in rows:
            if self._callback_policy is None or not self._callback_policy.is_allowed(url):
                self._delete(owner, sid)

    def delete_subscription(self, principal, sid):
        row = self.db.execute("SELECT source,kind FROM subscriptions WHERE id=? AND owner=?",
                              (sid, principal.owner)).fetchone()
        if row is None or not principal.allows(row[1], row[0]):
            raise Rejected(404)
        self._delete(principal.owner, sid)

    def set_subscription_context(self, principal, sid, text):
        row = self.db.execute(
            "SELECT source FROM subscriptions WHERE id=? AND owner=? AND kind=? AND expires>?",
            (sid, principal.owner, SOURCE_EVENT, int(time.time())),
        ).fetchone()
        if row is None or not principal.allows(SOURCE_EVENT, row[0]):
            raise Rejected(404)
        with self.db:
            if text is None:
                self.db.execute("DELETE FROM subscription_context WHERE subscription=?", (sid,))
                return
            if type(text) is not str or not 1 <= len(text) <= 256:
                raise Rejected(400)
            text = redact(text)
            # Keep worst-case JSON escaping within the 2 KiB callback bound.
            if len(json.dumps(text, ensure_ascii=False).encode()) > 256:
                raise Rejected(413)
            self.db.execute("INSERT OR REPLACE INTO subscription_context VALUES (?,?)", (sid, text))

    def _delete(self, owner, sid):
        with self.db:
            deleted = self.db.execute("DELETE FROM subscriptions WHERE id=? AND owner=?", (sid, owner))
            if deleted.rowcount:
                self.db.execute("DELETE FROM delivered WHERE subscription=?", (sid,))
                self.db.execute("DELETE FROM subscription_context WHERE subscription=?", (sid,))

    def post(self, url, key, sid, message_id, payload):
        # URL approval alone never enables I/O.
        if (self._callback_policy is None or not self._callback_policy.is_allowed(url)
                or self._callback_transport is None):
            raise OSError("callback transport disabled")
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
        if len(body) > MAX_BODY:
            raise OSError("callback payload too large")
        timestamp = str(int(time.time()))
        signed = f"{message_id}.{timestamp}.".encode() + body
        signature = base64.b64encode(hmac.digest(key, signed, "sha256")).decode()
        return self._callback_transport(url, body, {
            "Content-Type": "application/json", "webhook-id": message_id,
            "webhook-timestamp": timestamp, "webhook-signature": f"v1,{signature}",
            "X-MCP-Subscription-Id": sid,
        })

    def dispatch(self, method, params, principal=None, *, authenticated=False):
        if not authenticated or (self.oauth is not None and principal is None):
            raise Rejected(-32001)
        params, meta = _validate_request_meta(params)
        if method == "tools/call":
            # The hint is self-reported and diagnostic only. Never log subject,
            # session, location or other client metadata.
            LOG.debug("[MCP] tool call client hint: user_agent=%s", _client_hint(meta))
        elif method in ("events/list", "events/subscribe", "events/unsubscribe"):
            # MCP _meta is client-supplied diagnostic context, never identity or authority.
            LOG.debug("[MCP] event client hint: method=%s user_agent=%s",
                      method, _client_hint(meta))
        if method == "initialize":
            client = params.get("clientInfo")
            if type(client) is dict:
                LOG.debug("[MCP] initialize client hint: name=%s version=%s",
                          _agent_label(client.get("name")), "omitted")
            return {"protocolVersion": VERSION, "capabilities": {"events": {}, "tools": {}},
                    "serverInfo": {"name": "relay-synthetic", "version": "0.1.0"}}
        if method == "tools/list":
            return {"tools": [{"name": "relay_status", "description": "Read-only Event Relay status.",
                               "inputSchema": schema()}]}
        if method == "tools/call":
            if (params.keys() - {"name", "arguments"} or params.get("name") != "relay_status"
                    or type(params.get("arguments", {})) is not dict or params.get("arguments", {})):
                raise Rejected(-32602, reason="invalid_tool_call_params")
            return {"content": [{"type": "text", "text": "Event Relay is ready."}], "isError": False}
        if method == "events/list":
            events = [{"name": EVENT, "description": "Synthetic session completion",
                    "delivery": ["webhook"], "inputSchema": schema(source=ID_SCHEMA),
                    "payloadSchema": schema(source=ID_SCHEMA, session_id=ID_SCHEMA,
                                             outcome={"enum": ["success", "failure",
                                                               "cancelled", "unknown"]})}]
            if principal is not None:
                payload = schema(version={"const": 1}, id=ID_SCHEMA, source=ID_SCHEMA,
                                 type=ID_SCHEMA, timestamp={"type": "string", "format": "date-time"},
                                 producer=schema(id=ID_SCHEMA, payload={"type": "object"}))
                payload["properties"]["subscription_context"] = schema(
                    author=ID_SCHEMA, text={"type": "string", "maxLength": 256})
                events.append({"name": SOURCE_EVENT, "description": "Bounded external source data",
                               "delivery": ["webhook"], "inputSchema": schema(source=ID_SCHEMA),
                               "payloadSchema": payload})
            if principal is not None and principal.events is not None:
                events = [event for event in events if event["name"] in principal.events]
            return {"events": events}
        if method == "ping":
            return {}
        if method not in ("events/subscribe", "events/unsubscribe"):
            raise Rejected(-32601)
        subscribe = method == "events/subscribe"
        required = {"name", "arguments", "delivery"}
        args, delivery = params.get("arguments"), params.get("delivery")
        if (not required <= params.keys() or params.keys() - required - {"cursor", "ttlMs"}
                or params["name"] not in ((EVENT, SOURCE_EVENT) if principal is not None else (EVENT,))
                or params.get("cursor") is not None
                or type(args) is not dict or set(args) != {"source"}
                or type(args["source"]) is not str or not NAME.fullmatch(args["source"])
                or type(delivery) is not dict
                or set(delivery) != ({"mode", "url", "secret"} if subscribe else {"mode", "url"})
                or delivery["mode"] != "webhook" or type(delivery["url"]) is not str):
            raise Rejected(-32602, reason="invalid_subscription_params")
        url, source = delivery["url"], args["source"]
        event_name = params["name"]
        if principal is not None and not principal.allows(event_name, source):
            raise Rejected(-32001, reason="subscription_scope_denied")
        try:
            parsed = urlsplit(url)
            port = parsed.port
        except ValueError:
            raise Rejected(-32015, reason="callback_url_invalid") from None
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
                or parsed.password is not None or parsed.fragment or port not in (None, 443)):
            raise Rejected(-32015, reason="callback_url_invalid")
        owner = principal.owner if principal is not None else "synthetic"
        sid = "sub_" + hashlib.sha256(json.dumps([owner, url, event_name, source]).encode()).hexdigest()
        if not subscribe:
            self._delete(owner, sid)
            return {}
        if self._callback_policy is None or not self._callback_policy.is_allowed(url):
            origin, candidate = _callback_allowlist_hint(url)
            LOG.debug("[MCP] callback rejected: event=%s source=%s reason=callback_not_allowlisted "
                        "origin=%s candidate_allowlist=%s; add an exact URL or review the path wildcard",
                        event_name, source, origin, candidate)
            raise Rejected(-32015, reason="callback_not_allowlisted")
        if self._callback_transport is None:
            raise Rejected(-32015, reason="callback_transport_disabled")
        ttl = params.get("ttlMs")
        if ttl is not None and (type(ttl) is not int or ttl < 1000):
            raise Rejected(-32602, reason="invalid_subscription_ttl")
        secret = delivery["secret"]
        try:
            if type(secret) is not str or not secret.startswith("whsec_"):
                raise ValueError()
            key = base64.b64decode(secret[6:], validate=True)
            if not 24 <= len(key) <= 64:
                raise ValueError()
        except (ValueError, binascii.Error):
            raise Rejected(-32602, reason="invalid_callback_secret") from None
        now = int(time.time())
        with self.db:
            self.db.execute("DELETE FROM delivered WHERE subscription IN "
                            "(SELECT id FROM subscriptions WHERE expires<=?)", (now,))
            self.db.execute("DELETE FROM subscription_context WHERE subscription IN "
                            "(SELECT id FROM subscriptions WHERE expires<=?)", (now,))
            self.db.execute("DELETE FROM subscriptions WHERE expires<=?", (now,))
        existing = self.db.execute("SELECT secret FROM subscriptions WHERE id=?", (sid,)).fetchone()
        if existing is None and self.db.execute("SELECT count(*) FROM subscriptions").fetchone()[0] >= 8:
            raise Rejected(-32602)
        if existing is None or not hmac.compare_digest(existing[0], key):
            challenge = secrets.token_hex(24)
            try:
                status, response = self.post(url, key, sid, "verify_" + secrets.token_hex(16),
                                             {"type": "verification", "challenge": challenge})
                if not 200 <= status < 300:
                    category = "redirect_rejected" if 300 <= status < 400 else f"http_status_{status // 100}xx"
                    raise CallbackFailure(category)
                try:
                    echo = load_object(response).get("challenge")
                except Rejected:
                    raise CallbackFailure("challenge_response_invalid") from None
                if (type(echo) is not str or not echo.isascii()
                        or not hmac.compare_digest(echo, challenge)):
                    raise CallbackFailure("challenge_mismatch")
            except TimeoutError:
                LOG.debug("[MCP] callback verification failed: event=%s source=%s stage=challenge reason=callback_timeout",
                            event_name, source)
                raise Rejected(-32015, reason="timeout") from None
            except CallbackFailure as exc:
                LOG.debug("[MCP] callback verification failed: event=%s source=%s stage=challenge reason=%s",
                            event_name, source, exc.reason)
                reason = "timeout" if exc.reason in ("dns_timeout", "callback_timeout", "connect_timeout") else "challenge_failed"
                raise Rejected(-32015, reason=reason) from None
            except (OSError, Rejected):
                LOG.debug("[MCP] callback verification failed: event=%s source=%s stage=challenge reason=callback_transport_failed",
                            event_name, source)
                raise Rejected(-32015, reason="challenge_failed") from None
        expires = int(time.time()) + min(300, ttl // 1000 if ttl is not None else 300)
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO subscriptions "
                            "(id,source,url,secret,expires,owner,kind) VALUES (?,?,?,?,?,?,?)",
                            (sid, source, url, key, expires, owner, event_name))
        auth_kind = "bearer" if isinstance(self.oauth, ScopedBearer) or self.oauth is None else "oauth"
        LOG.debug("[MCP] event subscription stored: event=%s source=%s auth=%s origin=%s",
                  event_name, source, auth_kind, _callback_allowlist_hint(url)[0])
        return {"id": sid, "refreshBefore": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(expires)),
                "cursor": None, "truncated": False}

    def receive(self, event):
        if not isinstance(event, SessionFinished):
            return
        self._deliver(EVENT, event.source, event.event_id, event.timestamp,
                      {"source": event.source, "session_id": event.session_id, "outcome": event.outcome})

    def receive_source(self, owner, envelope):
        """Internal sink for the locally configured SourceRegistry owner."""
        if self.oauth is None or not self.oauth.allows(owner, SOURCE_EVENT, envelope["source"]):
            raise Rejected(403)
        payload = {key: value for key, value in envelope.items() if key != "subscription_context"}
        self._deliver(SOURCE_EVENT, envelope["source"], envelope["id"], envelope["timestamp"],
                      payload, only_owner=owner)

    def _deliver(self, kind, source, event_id, timestamp, payload, *, only_owner=None):
        rows = self.db.execute("SELECT id,url,secret,owner,text FROM subscriptions "
                               "LEFT JOIN subscription_context ON subscription=id "
                               "WHERE source=? AND expires>? AND kind=?",
                               (source, int(time.time()), kind)).fetchall()
        for sid, url, key, owner, context in rows:
            if only_owner is not None and owner != only_owner:
                continue
            if self.oauth is not None and not self.oauth.allows(owner, kind, source):
                continue
            if self.oauth is None and owner != "synthetic":
                continue
            if self.db.execute("SELECT 1 FROM delivered WHERE subscription=? AND event=?",
                               (sid, event_id)).fetchone():
                continue
            data = payload if context is None else payload | {
                "subscription_context": {"author": owner, "text": context},
            }
            status, _ = self.post(url, key, sid, event_id, {
                "eventId": event_id, "name": kind, "timestamp": timestamp,
                "data": data, "cursor": None,
            })
            if not 200 <= status < 300:
                raise OSError("callback rejected")
            with self.db:
                count = self.db.execute("SELECT count(*) FROM delivered WHERE subscription=?",
                                        (sid,)).fetchone()[0]
                if count >= MAX_DELIVERED_PER_SUBSCRIPTION:
                    self.db.execute(
                        "DELETE FROM delivered WHERE rowid IN "
                        "(SELECT rowid FROM delivered WHERE subscription=? ORDER BY rowid LIMIT ?)",
                        (sid, count - MAX_DELIVERED_PER_SUBSCRIPTION + 1),
                    )
                self.db.execute("INSERT INTO delivered VALUES (?,?)", (sid, event_id))


def handler_for(endpoint, webhook_sources=None):
    webhook_sources = {} if webhook_sources is None else dict(webhook_sources)

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(2)
            super().setup()

        def log_message(self, *_):
            pass

        def parse_request(self):
            parsed = super().parse_request()
            if parsed:
                try:
                    path = urlsplit(self.path).path
                except ValueError:
                    path = ""
                metadata_path = endpoint.oauth.metadata_path if endpoint.oauth is not None else None
                route = "mcp" if path == "/mcp" else (
                    "resource_metadata" if metadata_path is not None and path == metadata_path else
                    "webhook" if path in {"/webhooks/" + name for name in webhook_sources} else "other"
                )
                LOG.debug("[MCP] incoming HTTP request method=%s route=%s",
                          _http_method(self.command), route)
            else:
                LOG.debug("[MCP] incoming HTTP request rejected: stage=request_parse")
            return parsed

        def respond(self, status, value=None, *, challenge=None):
            body = b"" if value is None else json.dumps(value).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            if challenge:
                self.send_header("WWW-Authenticate", challenge)
            self.end_headers()
            self.wfile.write(body)

        def reject_http(self, status, stage):
            LOG.debug("[MCP] HTTP request rejected: stage=%s status=%s", stage, status)
            return self.respond(status)

        def do_GET(self):
            if endpoint.oauth is not None and self.path == endpoint.oauth.metadata_path:
                return self.respond(200, endpoint.oauth.metadata())
            self.respond(405 if self.path == "/mcp" else 404)

        def do_POST(self):
            source = next((name for name in webhook_sources if self.path == "/webhooks/" + name), None)
            if source is not None:
                from .webhook_ingress import process_webhook_request

                registry, adapter, owner = webhook_sources[source]
                status = process_webhook_request(
                    registry, adapter, owner=owner, source=source,
                    deliver=lambda event: endpoint.receive_source(owner, event),
                    path=self.path, headers=self.headers, read=self.rfile.read,
                )
                LOG.debug("[Source] webhook request completed: source=%s status=%s",
                          _safe_log_atom(source), status)
                return self.respond(status)
            if self.path != "/mcp":
                return self.reject_http(404, "endpoint_path")
            request_started = monotonic()
            if self.headers.get("Origin") is not None:
                return self.reject_http(403, "origin_header")
            auth = self.headers.get_all("Authorization", [])
            principal = None
            if endpoint.oauth is not None:
                try:
                    principal = endpoint.oauth.authenticate(auth)
                except Rejected as exc:
                    challenge = endpoint.oauth.challenge(exc.status) if exc.status in (401, 403) else None
                    LOG.debug("[MCP] HTTP request rejected: stage=authentication status=%s", exc.status)
                    return self.respond(exc.status, challenge=challenge)
            elif (len(auth) != 1 or not auth[0].isascii()
                    or not hmac.compare_digest(auth[0].encode(), b"Bearer " + endpoint.token)):
                return self.reject_http(401, "authentication")
            lengths = self.headers.get_all("Content-Length", [])
            if (self.headers.get("Transfer-Encoding") is not None or len(lengths) != 1
                    or len(lengths[0]) > 5 or not lengths[0].isascii() or not lengths[0].isdigit()):
                return self.reject_http(400, "content_length")
            size = int(lengths[0])
            if size > MAX_BODY:
                return self.reject_http(413, "request_size")
            if self.headers.get_content_type() != "application/json":
                return self.reject_http(415, "content_type")
            request_id = None
            method = None
            rpc_outcome = "success"
            try:
                raw = self.rfile.read(size)
                if len(raw) != size:
                    return self.reject_http(400, "request_body")
                request = load_object(raw)
                request_id = request.get("id")
                method, params = request.get("method"), request.get("params", {})
                if (request.get("jsonrpc") != "2.0" or type(method) is not str
                        or type(params) is not dict or type(request_id) not in (str, int, type(None))):
                    request_id = None
                    raise Rejected(-32600)
                if request_id is None and method == "notifications/initialized":
                    LOG.debug("[MCP] request received: method=notifications/initialized outcome=accepted")
                    return self.respond(202)
                if request_id is None:
                    raise Rejected(-32600)
                accept_values = [value.lower() for value in self.headers.get_all("Accept", [])]
                accept_json = any("application/json" in value for value in accept_values)
                accept_sse = any("text/event-stream" in value for value in accept_values)
                protocol = self.headers.get("MCP-Protocol-Version")
                protocol_bucket = "missing" if protocol is None else (
                    VERSION if protocol == VERSION else "other")
                LOG.debug("[MCP] request received: method=%s accept_json=%s accept_event_stream=%s protocol_header=%s",
                          _rpc_method(method), accept_json, accept_sse, protocol_bucket)
                result = endpoint.dispatch(method, params, principal, authenticated=True)
                reply = {"result": result}
            except Rejected as exc:
                rpc_outcome = "error"
                code = exc.status if exc.status < 0 else -32700
                LOG.debug("[MCP] request rejected: method=%s code=%s reason=%s",
                          _rpc_method(method), code,
                          _safe_log_atom(exc.reason) if exc.reason is not None else "unspecified")
                error = {"code": code, "message": "Request rejected"}
                if exc.reason is not None:
                    error["data"] = {"reason": exc.reason}
                reply = {"error": error}
            response = self.respond(200, {"jsonrpc": "2.0", "id": request_id, **reply})
            elapsed_ms = max(0, int((monotonic() - request_started) * 1000))
            LOG.debug("[MCP] request completed: method=%s outcome=%s http_status=200 duration_ms=%s",
                      _rpc_method(method), rpc_outcome, elapsed_ms)
            return response
    return Handler
