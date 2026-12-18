"""Bounded, redacted forwarding for structured helper-process logs."""
import json
import logging
import math
import re
from threading import Thread

LOG = logging.getLogger("relay")
MAX_RECORD = 8192
LEVELS = {"DEBUG": logging.DEBUG, "INFO": logging.INFO,
          "WARN": logging.WARNING, "WARNING": logging.WARNING,
          "ERROR": logging.ERROR, "FATAL": logging.ERROR}
HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
MESSAGE_CATEGORIES = (
    ("authentication", ("auth", "token", "oauth", "login", "credential")),
    ("http", ("http", "request", "response", "handler")),
    ("storage", ("sqlite", "database", "storage", "persist")),
    ("lifecycle", ("server", "startup", "shutdown", "listen", "ready")),
)
TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})\Z")


def _message_category(record):
    message = record.get("msg", record.get("message"))
    if type(message) is not str:
        return "unknown"
    normalized = message.lower()
    for category, markers in MESSAGE_CATEGORIES:
        if any(marker in normalized for marker in markers):
            return category
    return "other"


def _safe_record(record):
    """Keep typed diagnostics only; never forward helper-controlled text."""
    safe = {}
    safe["category"] = _message_category(record)
    for key in ("time", "timestamp"):
        value = record.get(key)
        if type(value) is str and len(value) <= 64 and TIMESTAMP.fullmatch(value):
            safe[key] = value
    method = record.get("method")
    if type(method) is str and method.upper() in HTTP_METHODS:
        safe["method"] = method.upper()
    status = record.get("status")
    if type(status) is int and 100 <= status <= 599:
        safe["status"] = status
    for key in ("duration", "duration_ms"):
        value = record.get(key)
        bounded = (type(value) is int and 0 <= value <= 86_400_000) or (
            type(value) is float and math.isfinite(value) and 0 <= value <= 86_400_000
        )
        if bounded:
            safe[key] = value
    return safe


def forward_component_logs(stream, component):
    """Forward JSON lines with a component marker; omit unstructured/large data."""
    while True:
        line = stream.readline(MAX_RECORD + 1)
        if not line:
            return
        if len(line) > MAX_RECORD:
            while line and not line.endswith("\n"):
                line = stream.readline(MAX_RECORD + 1)
            LOG.debug("[%s] helper log record omitted: size_limit", component)
            continue
        try:
            record = json.loads(line)
        except (ValueError, RecursionError):
            LOG.debug("[%s] helper log record omitted: invalid_json", component)
            continue
        if type(record) is not dict:
            LOG.debug("[%s] helper log record omitted: invalid_shape", component)
            continue
        level_name = record.get("level")
        level = LEVELS.get(level_name.upper()) if type(level_name) is str else None
        if level is None:
            LOG.debug("[%s] helper log record omitted: unknown_level", component)
            continue
        safe = _safe_record(record)
        message = json.dumps(safe, ensure_ascii=True, separators=(",", ":"))
        LOG.log(level, "[%s] level=%s fields=%s", component, logging.getLevelName(level), message)


def start_component_log_forwarder(process, component):
    stream = getattr(process, "stdout", None)
    if stream is None:
        return None
    thread = Thread(target=forward_component_logs, args=(stream, component),
                    name=f"relay-logs-{component.lower()}", daemon=True)
    thread.start()
    return thread
