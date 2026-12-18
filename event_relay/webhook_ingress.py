"""Opt-in signed webhook request handler. The caller owns exposure and its sink."""
from http.server import BaseHTTPRequestHandler

from .core import MAX_BODY, Rejected
from .sources import valid_id


def handler_for_webhook(registry, adapter, *, owner, source, deliver):
    if not valid_id(owner) or not valid_id(source):
        raise ValueError("invalid webhook binding")
    path = "/webhooks/" + source

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(2)
            super().setup()

        def log_message(self, *_):
            pass

        def respond(self, status):
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_POST(self):
            status = process_webhook_request(
                registry, adapter, owner=owner, source=source, deliver=deliver,
                path=self.path, headers=self.headers, read=self.rfile.read,
            )
            return self.respond(status)

    return Handler


def process_webhook_request(registry, adapter, *, owner, source, deliver, path, headers, read):
    """Apply bounded HTTP framing and HMAC checks before decoding event data."""
    if path != "/webhooks/" + source:
        return 404
    if headers.get("Transfer-Encoding") is not None:
        return 400
    lengths = headers.get_all("Content-Length", [])
    if (len(lengths) != 1 or len(lengths[0]) > 5
            or not lengths[0].isascii() or not lengths[0].isdigit()):
        return 400
    length = int(lengths[0])
    if length > MAX_BODY:
        return 413
    if headers.get_content_type() != "application/json":
        return 415
    fields = {}
    for name, argument in (("webhook-id", "message_id"), ("webhook-timestamp", "timestamp"),
                           ("webhook-signature", "signature")):
        values = headers.get_all(name, [])
        if len(values) != 1 or not values[0].isascii() or len(values[0]) > 64:
            return 401
        fields[argument] = values[0]
    try:
        body = read(length)
    except TimeoutError:
        return 408
    if len(body) != length:
        return 400
    try:
        return adapter.ingest_webhook(registry, owner, source, body, deliver, **fields)
    except Rejected as exc:
        return exc.status
    except OSError:
        return 503
