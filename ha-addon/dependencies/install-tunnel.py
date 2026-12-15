"""Install the architecture-matched, checksum-pinned OpenAI runtime and notices."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import sys
from urllib.request import urlopen
from zipfile import ZipFile

PINS = {
    "amd64": "0283587a666e73943e6c1ecfc650e8b63eafa57aa1bd5a87aa6623d531bc8cbd",
    "arm64": "ce2dd7b6b1a33ec09fdd6ea44879ed86ed1ff7170dc24f3b3ac7f31134e84fff",
}

arch = sys.argv[1]
name = f"tunnel-client-runtime-v0.0.23-linux-{arch}"
with urlopen(f"https://github.com/openai/tunnel-client/releases/download/v0.0.23/{name}.zip",
             timeout=30) as response:
    data = response.read(12 * 1024 * 1024 + 1)
if sha256(data).hexdigest() != PINS[arch]:
    raise ValueError("tunnel-client archive does not match the official digest")
with ZipFile(BytesIO(data)) as archive:
    binary = Path("/usr/local/bin/tunnel-client")
    binary.write_bytes(archive.read("tunnel-client-runtime"))
    binary.chmod(0o755)
    notice = Path("/usr/local/share/licenses/tunnel-client")
    notice.mkdir(parents=True)
    for entry in ("LICENSE", "NOTICE", name + "-licenses.txt", name + ".spdx.json"):
        (notice / entry).write_bytes(archive.read(entry))
