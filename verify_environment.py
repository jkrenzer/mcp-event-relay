"""Fail unless target runtime and editable distribution metadata are present."""
import importlib.metadata
import json
from pathlib import Path
import sys
from urllib.parse import unquote, urlparse
import event_relay

assert sys.version_info[:2] == (3, 14), sys.version
distribution = importlib.metadata.distribution("event-relay-pilot")
direct = json.loads(distribution.read_text("direct_url.json") or "{}")
assert direct.get("dir_info", {}).get("editable") is True, direct
root = Path(unquote(urlparse(direct["url"]).path)).resolve()
assert root == Path(__file__).resolve().parent, direct
assert Path(event_relay.__file__).resolve().parent == root / "event_relay"
print("Verified Python", sys.version)
print("Verified editable installation:", direct)
