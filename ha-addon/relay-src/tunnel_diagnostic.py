"""Emit a fixed projection of local tunnel health. Never read credentials."""
from http.client import HTTPConnection, HTTPException
import json
import re
import time


ENUMS = {
    "state": set("pending complete not_advertised failed disabled unknown not_observed "
                 "discovered server_discovered ready waiting backoff polling idle "
                 "initialized running settled error auth_required unsupported "
                 "in_flight succeeded connected disconnected active paused".split()),
    "status": set("ok unknown degraded disabled unavailable error pending failed".split()),
    "reason_code": set("metadata_not_advertised discovery_failed disabled_by_configuration "
                       "connection_refused timeout auth_required transport_error "
                       "tunnel_use_forbidden not_observed startup_wait_timeout".split()),
    "probe_type": {"www_authenticate", "protected_resource_metadata", "authorization_server_metadata"},
    "method": {"GET", "POST", "OTHER"},
    "disposition": set("pending accepted fallback retry redirect not_advertised "
                       "terminal_failure cancelled".split()),
    "transport": {"http-streamable", "http_streamable", "stdio"},
}
COUNTERS = {"attempts", "successes", "failures", "poll_attempts", "poll_successes",
            "poll_failures", "successful_polls", "failed_polls", "empty_polls", "nonempty_polls"}
OBJECTS = {"details", "startup_probe", "initialize", "tools_list", "poll", "last_poll", "counters"}
FLAGS = {"ready", "ok", "complete", "discovery_complete", "limited", "pending", "in_flight"}


def project(value, depth=0):
    if type(value) is not dict or depth > 3:
        return {}
    output = {}
    for key in ENUMS.keys() & value.keys():
        item = value[key]
        output[key] = item if type(item) is str and item in ENUMS[key] else "unrecognized"
    for key in FLAGS & value.keys():
        if type(value[key]) is bool:
            output[key] = value[key]
    for key in (COUNTERS | {"status_code", "http_status"}) & value.keys():
        item = value[key]
        if type(item) is int and 0 <= item <= 2**31 - 1:
            output[key] = item
    for key in OBJECTS & value.keys():
        output[key] = project(value[key], depth + 1)
    if depth < 3:
        for key in {"active_probes", "recent_probes"} & value.keys():
            if type(value[key]) is list:
                output[key] = [project(item, depth + 1) for item in value[key][-16:]]
    return output


def readiness(body):
    # Match the documented leading gate, never emit error suffixes.
    prefix = re.sub(rb"[_-]", b" ", body[:160].strip().lower())
    for start, label in (
        (b"oauth discovery pending", "oauth_pending"),
        (b"oauth discovery failed", "oauth_failed"),
        (b"mcp probe failed", "mcp_probe_failed"),
        (b"mcp startup probe failed", "mcp_probe_failed"),
        (b"ready (mcp initialize requires auth", "ready_auth_required"),
        (b"ready (mcp startup probe timed out", "ready_probe_timeout"),
        (b"ready", "ready"),
    ):
        if prefix == start or any(prefix.startswith(start + suffix) for suffix in (b":", b" ", b")")):
            return label
    return "unrecognized"


def fetch(port, path, *, method="GET", body=None, projection=None):
    conn = HTTPConnection("127.0.0.1", port, timeout=1)
    try:
        conn.request(method, path, body, {"Accept": "application/json",
                                        "Content-Type": "application/json"})
        with conn.getresponse() as response:
            result = {"http": response.status}
            if projection:
                raw = response.read(24577)
                if len(raw) > 24576:
                    result["body"] = "oversized"
                elif projection == "ready":
                    result["gate"] = readiness(raw)
                else:
                    try:
                        result["state"] = project(json.loads(raw))
                    except (ValueError, RecursionError):
                        result["body"] = "invalid_json"
            return result
    except ConnectionRefusedError:
        return {"error": "connection_refused"}
    except TimeoutError:
        return {"error": "timeout"}
    except (OSError, HTTPException):
        return {"error": "transport"}
    finally:
        conn.close()


def main():
    request = b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'
    print(json.dumps({"local": {
        "initialize_without_bearer": fetch(8765, "/mcp", method="POST", body=request),
        "mcp_get": fetch(8765, "/mcp"),
        "metadata_at_mcp": fetch(8765, "/.well-known/oauth-protected-resource/mcp"),
        "metadata_at_root": fetch(8765, "/.well-known/oauth-protected-resource"),
    }}, sort_keys=True), flush=True)
    for sample in range(3):
        result = {"sample": sample + 1, "liveness": fetch(8080, "/healthz"),
                  "readiness": fetch(8080, "/readyz", projection="ready")}
        for component in ("mcp", "oauth", "harpoon", "control-plane"):
            result[component] = fetch(8080, f"/health/{component}", projection="json")
        print(json.dumps(result, sort_keys=True), flush=True)
        if sample < 2:
            time.sleep(2)


if __name__ == "__main__":
    main()
