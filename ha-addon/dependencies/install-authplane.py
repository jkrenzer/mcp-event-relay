"""Install the pinned official AuthPlane archive for the target platform."""
from hashlib import file_digest
from pathlib import Path
import sys
import tarfile
from tempfile import TemporaryDirectory
from urllib.request import urlopen

PINS = {
    "amd64": "35eb96366fef2bb5533b426550aad04277853dbbcff9576be7832358d197c795",
    "arm64": "5aa957e8b18e8e668cd31a982e157be90e31ebaf017cb0d9f5a30167b6dbe963",
}


def install(arch):
    expected = PINS[arch]
    url = ("https://github.com/AuthPlane/authserver/releases/download/v0.2.4/"
           f"authserver_0.2.4_linux_{arch}.tar.gz")
    with TemporaryDirectory() as work:
        path = Path(work) / "release.tar.gz"
        with urlopen(url, timeout=30) as response, path.open("wb") as stream:
            data = response.read(16 * 1024 * 1024 + 1)
            if len(data) > 16 * 1024 * 1024:
                raise ValueError("AuthPlane release archive exceeds its size bound")
            stream.write(data)
        with path.open("rb") as stream:
            if file_digest(stream, "sha256").hexdigest() != expected:
                raise ValueError("AuthPlane release archive does not match the signed pin")
        target = Path("/opt/authplane")
        target.mkdir()
        with tarfile.open(path) as archive:
            for name in ("authserver", "LICENSE"):
                member = archive.getmember(name)
                if not member.isfile():
                    raise ValueError("unexpected AuthPlane archive member type")
                archive.extract(member, target, filter="data")
        (target / "authserver").chmod(0o755)


if __name__ == "__main__":
    install(sys.argv[1])
