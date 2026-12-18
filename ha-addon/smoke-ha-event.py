"""Network-disabled packaged HA-to-MCP callback smoke using synthetic peers."""
from collections import deque
from contextlib import contextmanager
from contextlib import closing
import base64
import hmac
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import subprocess
import sys
import time

sys.path.insert(0, "/relay")

CONTROL = Path("/tmp/relay-ha-smoke")
OPTIONS = Path("/data/options.json")
TOKEN = "synthetic-relay-bearer-0123456789abcdef"
HA_TOKEN = "synthetic-ha-source-token"
CALLBACK = "https://events.example.invalid/mcp/synthetic-instance"
LEGACY_CALLBACK = "https://legacy.example.invalid/relay/callback"
CALLBACK_KEY = b"c" * 32


def write_json(path, value):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value, separators=(",", ":")), encoding="utf-8")
    temporary.replace(path)


class FixtureHASocket:
    """Minimal WebSocket-port fixture; protocol framing remains in production code."""

    def __init__(self):
        self.frames = deque([{"type": "auth_required"}])
        self.subscribed = False
        self.first_sent = False
        self.second_sent = False
        self.closed = False

    def send(self, message):
        request = json.loads(message)
        if request["type"] == "auth":
            if request.get("access_token") != HA_TOKEN:
                raise OSError("synthetic HA authentication mismatch")
            self.frames.append({"type": "auth_ok"})
        elif request["type"] == "subscribe_events":
            if request.get("event_type") != "relay_test":
                raise OSError("HA event filter mismatch")
            self.subscribed = True
            self.frames.append({"id": request["id"], "type": "result", "success": True})
        elif request["type"] == "unsubscribe_events":
            self.frames.append({"id": request["id"], "type": "result", "success": True})
        else:
            raise OSError("unexpected synthetic HA operation")

    def recv(self, timeout):
        if self.frames:
            return json.dumps(self.frames.popleft(), separators=(",", ":"))
        if self.subscribed and not self.first_sent and (CONTROL / "produce-first").exists():
            self.first_sent = True
            return json.dumps({"type": "event", "id": 1, "event": {
                "event_type": "relay_test", "event_id": "fixture-ha-event-1",
                "time_fired": "2026-12-17T20:00:00Z", "origin": "LOCAL",
                "data": {"entity_id": "sensor.synthetic", "marker": "ha-event-smoke",
                         "api_key": "must-not-be-delivered"},
                "context": {"id": "fixture-context"},
            }}, separators=(",", ":"))
        if self.subscribed and self.first_sent and not self.second_sent and (CONTROL / "produce-second").exists():
            self.second_sent = True
            (CONTROL / "second-seen").write_text("seen", encoding="ascii")
            return json.dumps({"type": "event", "id": 1, "event": {
                "event_type": "relay_test", "event_id": "fixture-ha-event-2",
                "time_fired": "2026-12-17T20:00:01Z", "origin": "LOCAL",
                "data": {"entity_id": "sensor.synthetic", "marker": "after-unsubscribe"},
                "context": {"id": "fixture-context-2"},
            }}, separators=(",", ":"))
        raise TimeoutError("synthetic HA fixture has no event yet")

    def close(self):
        self.closed = True


def worker():
    import run as relay
    from event_relay.private_runtime import private_runtime as real_private_runtime
    from event_relay.source_ha import HAEventSubscription

    def open_synthetic_ha(url, token, *, allowlist, source_name):
        if (url != "ws://homeassistant:8123/api/websocket" or token != HA_TOKEN
                or source_name != "homeassistant"):
            raise AssertionError("App did not use configured synthetic HA input")
        return HAEventSubscription(FixtureHASocket(), token, allowlist=allowlist,
                                   source_name=source_name)

    observations = []

    def callback_sender(host, address, path, body, headers, *, deadline, max_response):
        if (host not in ("events.example.invalid", "legacy.example.invalid")
                or address != "93.184.215.14"
                or path not in ("/mcp/synthetic-instance", "/relay/callback")
                or max_response < 256 or len(body) > 2048):
            raise OSError("synthetic callback policy mismatch")
        signed = (headers["webhook-id"] + "." + headers["webhook-timestamp"] + ".").encode() + body
        expected = "v1," + base64.b64encode(hmac.digest(CALLBACK_KEY, signed, "sha256")).decode()
        if not hmac.compare_digest(headers.get("webhook-signature", ""), expected):
            raise OSError("synthetic callback signature mismatch")
        packet = json.loads(body)
        if packet.get("type") == "verification":
            response = json.dumps({"challenge": packet["challenge"]}).encode()
            observations.append({"kind": "challenge", "valid_signature": True})
            write_json(CONTROL / "callbacks.json", observations)
            return 200, response
        if headers.get("X-MCP-Subscription-Id") is None or headers["webhook-id"] != packet.get("eventId"):
            raise OSError("synthetic callback correlation mismatch")
        observations.append({"kind": "event", "host": host, "payload": packet})
        write_json(CONTROL / "callbacks.json", observations)
        return 204, b""

    @contextmanager
    def synthetic_runtime(*args, **kwargs):
        kwargs["callback_resolver"] = lambda host, *, deadline: ["93.184.215.14"]
        kwargs["callback_sender"] = callback_sender
        with real_private_runtime(*args, **kwargs) as result:
            yield result

    relay.open_ha_subscription = open_synthetic_ha
    relay.private_runtime = synthetic_runtime
    relay.run()


def rpc(method, params=None):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                       "params": params or {}}, separators=(",", ":")).encode()
    with closing(HTTPConnection("127.0.0.1", 8765, timeout=2)) as connection:
        connection.request("POST", "/mcp", body=body, headers={
            "Authorization": "Bearer " + TOKEN,
            "Content-Type": "application/json",
        })
        response = connection.getresponse()
        return response.status, json.loads(response.read())


def wait_for(predicate):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return False


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "worker":
        worker()
        return
    CONTROL.mkdir(mode=0o777, parents=True, exist_ok=True)
    CONTROL.chmod(0o777)
    config = {
        "log_level": "debug", "auth_mode": "scoped_bearer", "authplane": False,
        "owner": "ha-owner",
        "bearer_grants": [{"owner": "ha-owner", "token": TOKEN,
                            "sources": ["homeassistant"], "events": ["relay.source.v1"]}],
        "inputs": [{"name": "homeassistant", "kind": "homeassistant-event",
                    "enabled": True, "owner": "ha-owner",
                    "websocket_url": "ws://homeassistant:8123/api/websocket",
                    "allowed_events": ["relay_test"], "token": HA_TOKEN,
                    "callback_url": LEGACY_CALLBACK,
                    "callback_urls": ["https://events.example.invalid/mcp/*"]}],
    }
    OPTIONS.write_text(json.dumps(config), encoding="utf-8")
    OPTIONS.chmod(0o600)
    child = subprocess.Popen([sys.executable, "/smoke-ha-event.py", "worker"],
                             stdout=sys.stdout, stderr=sys.stderr)
    try:
        ready = wait_for(lambda: child.poll() is None and _ready())
        if not ready:
            raise AssertionError("packaged App did not become ready")
        status, response = rpc("initialize")
        if status != 200 or "events" not in response["result"]["capabilities"]:
            raise AssertionError("authenticated MCP initialize failed")
        status, response = rpc("events/list")
        if status != 200 or [entry["name"] for entry in response["result"]["events"]] != ["relay.source.v1"]:
            raise AssertionError("authenticated event discovery failed")
        callback_secret = "whsec_" + base64.b64encode(CALLBACK_KEY).decode()
        params = {"name": "relay.source.v1", "arguments": {"source": "homeassistant"},
                  "delivery": {"mode": "webhook", "url": CALLBACK, "secret": callback_secret}}
        status, response = rpc("events/subscribe", params)
        if status != 200 or not response.get("result", {}).get("id"):
            raise AssertionError("synthetic subscription failed")
        legacy_params = params | {"delivery": params["delivery"] | {"url": LEGACY_CALLBACK}}
        status, response = rpc("events/subscribe", legacy_params)
        if status != 200 or not response.get("result", {}).get("id"):
            raise AssertionError("legacy exact callback subscription failed")
        if not wait_for(lambda: (CONTROL / "callbacks.json").exists()
                        and len(json.loads((CONTROL / "callbacks.json").read_text(encoding="utf-8"))) == 2):
            raise AssertionError("signed callback challenge was not observed")
        (CONTROL / "produce-first").write_text("go", encoding="ascii")
        if not wait_for(lambda: (CONTROL / "callbacks.json").exists()
                        and len(json.loads((CONTROL / "callbacks.json").read_text(encoding="utf-8"))) == 4):
            raise AssertionError("synthetic HA event did not reach callback")
        observations = json.loads((CONTROL / "callbacks.json").read_text(encoding="utf-8"))
        event = observations[2]
        payload = event["payload"]
        if ({observation.get("host") for observation in observations[2:]} != {
                "events.example.invalid", "legacy.example.invalid"}
                or event["kind"] != "event" or payload["name"] != "relay.source.v1"
                or payload["data"]["producer"]["payload"]["data"]["marker"] != "ha-event-smoke"
                or "api_key" in payload["data"]["producer"]["payload"]["data"]):
            raise AssertionError("HA event envelope or redaction mismatch")
        for subscribed in (params, legacy_params):
            unsubscribe = subscribed | {"delivery": {"mode": "webhook", "url": subscribed["delivery"]["url"]}}
            status, response = rpc("events/unsubscribe", unsubscribe)
            if status != 200 or response.get("result") != {}:
                raise AssertionError("synthetic subscription removal failed")
        (CONTROL / "produce-second").write_text("go", encoding="ascii")
        if not wait_for(lambda: (CONTROL / "second-seen").exists()):
            raise AssertionError("HA fixture did not produce its post-unsubscribe event")
        status, _ = rpc("tools/list")
        if status != 200:
            raise AssertionError("authenticated post-unsubscribe barrier request failed")
        observations = json.loads((CONTROL / "callbacks.json").read_text(encoding="utf-8"))
        if len(observations) != 4:
            raise AssertionError("an event was delivered after unsubscribe")
        print("PASS packaged HA source, authenticated MCP subscribe, signed callback, unsubscribe and silence")
    finally:
        child.terminate()
        try:
            child.wait(timeout=6)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=3)
        OPTIONS.unlink(missing_ok=True)


def _ready():
    try:
        status, _ = rpc("initialize")
        return status == 200
    except OSError:
        return False


if __name__ == "__main__":
    main()
