"""Reproduce the Supervisor's root-owned options file in an isolated container."""
from http.client import HTTPConnection
from pathlib import Path
import json
import os
import pwd
import subprocess
import sys
import time

assert os.geteuid() == 0
assert set(os.listdir("/sys/class/net")) == {"lo"}
options = Path("/data/options.json")
# The runtime needs to traverse /data to reach its private owned subfolders;
# only Supervisor's options file itself must remain root-readable only.
options.parent.chmod(0o711)
options.write_text(json.dumps({
    "auth_mode": "disabled", "authplane": False, "tunnel": False,
    "edge_oauth": False, "edge_mcp": False, "resource": "", "issuer": "",
    "owner": "", "tunnel_id": "",
}), encoding="utf-8")
options.chmod(0o600)
user = pwd.getpwnam("vscode")
old = subprocess.run([sys.executable, "/relay/run.py"], user=user.pw_uid, group=user.pw_gid,
                     extra_groups=[], capture_output=True, timeout=5)
assert old.returncode and b"options.json: permission denied" in old.stderr
child = subprocess.Popen([sys.executable, "/relay/run.py"])
try:
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and child.poll() is None:
        connection = HTTPConnection("127.0.0.1", 8765, timeout=1)
        try:
            connection.request("POST", "/mcp")
            assert connection.getresponse().status == 401
            break
        except ConnectionRefusedError:
            time.sleep(0.1)
        finally:
            connection.close()
    else:
        raise AssertionError("Relay listener did not start")
    status = Path(f"/proc/{child.pid}/status").read_text().splitlines()
    for key, value in (("Uid:", user.pw_uid), ("Gid:", user.pw_gid)):
        ids = next(line for line in status if line.startswith(key)).split()[1:]
        assert ids == [str(value)] * 4
    print("PASS root-only Supervisor options, unprivileged Relay runtime, default MCP denial")
finally:
    if child.poll() is None:
        subprocess.run([sys.executable, "-c", "import os, signal, sys; os.kill(int(sys.argv[1]), signal.SIGTERM)",
                        str(child.pid)], user=user.pw_uid,
                       group=user.pw_gid, extra_groups=[], check=True, timeout=3)
        child.wait(timeout=5)
