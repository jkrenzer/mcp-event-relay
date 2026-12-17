"""Create the private, locally importable aarch64 full test bundle."""
from hashlib import file_digest
from io import BytesIO
from pathlib import Path
import re
from shutil import copyfile
import sys
import tarfile
from zipfile import ZIP_DEFLATED, ZipFile

APP = Path(__file__).resolve().parent
AUTH = "authserver_0.2.4_linux_arm64.tar.gz"
TUNNEL = "tunnel-client-runtime-v0.0.23-linux-arm64.zip"
PINS = {
    AUTH: "5aa957e8b18e8e668cd31a982e157be90e31ebaf017cb0d9f5a30167b6dbe963",
    TUNNEL: "ce2dd7b6b1a33ec09fdd6ea44879ed86ed1ff7170dc24f3b3ac7f31134e84fff",
}


def sha(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def require_arm64(stream):
    header = stream.read(20)
    if header[:6] != b"\x7fELF\x02\x01" or int.from_bytes(header[18:20], "little") != 183:
        raise ValueError("expected a Linux ARM64 executable")


def export(outputs, label="event-relay-ha-aarch64"):
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,80}", label):
        raise ValueError("invalid bundle label")
    source = outputs / "relay-arm64-artifacts"
    release = outputs / "authplane-v0.2.4-verification" / "checksums.txt"
    if (sha(release) != "19a34dd0d41be5dfc884b4c1cc90d09bd8c2489d34035dddc16bb7cc6d7d3642"
            or [PINS[AUTH], AUTH] not in [line.split() for line in release.read_text().splitlines()]):
        raise ValueError("ARM64 archive entry differs from the verified signed checksum manifest")
    for filename, digest in PINS.items():
        if sha(source / filename) != digest:
            raise ValueError(f"release artifact differs from pin: {filename}")
    with tarfile.open(source / AUTH) as archive, archive.extractfile("authserver") as binary:
        require_arm64(binary)
    with ZipFile(source / TUNNEL) as archive:
        require_arm64(BytesIO(archive.read("tunnel-client-runtime")[:20]))

    lock = APP.parent / "tools/authplane-linux-arm64-cp314.lock"
    wheels = sorted((source / "wheels").glob("*.whl"))
    if len(wheels) != 4 or {sha(path) for path in wheels} != set(re.findall(
        r"--hash=sha256:([a-f0-9]{64})", lock.read_text()
    )):
        raise ValueError("ARM64 wheel set differs from pinned hashes")

    ha_lock = APP.parent / "tools/ha-app-websockets.lock"
    ha_wheel = outputs / "ha-app-wheelhouse" / "websockets-16.0-py3-none-any.whl"
    if "--hash=sha256:" + sha(ha_wheel) not in ha_lock.read_text().split():
        raise ValueError("HA WebSocket wheel differs from pinned hash")

    bundle = outputs / label
    bundled_zip = outputs / f"{label}.zip"
    checksum = outputs / f"{label}.zip.sha256"
    if any(path.exists() for path in (bundle, bundled_zip, checksum)):
        raise FileExistsError("move the existing bundle aside before exporting again")
    app = bundle / "event_relay"
    assets = app / "arm64-artifacts"
    (assets / "wheels").mkdir(parents=True)
    (app / "relay-src").mkdir()
    (app / "translations").mkdir()
    for filename in ("run.py", "edge.py", "authplane_users.py", "authplane_clients.py"):
        copyfile(APP / filename, app / filename)
    copyfile(APP / "translations/en.yaml", app / "translations/en.yaml")
    for filename in sorted((APP.parent / "event_relay").glob("*.py")):
        copyfile(filename, app / "relay-src" / filename.name)
    config = (APP / "config.yaml").read_text()
    config, changes = re.subn(r"^arch:.*$", "arch: [aarch64]", config, flags=re.MULTILINE)
    if changes != 1:
        raise ValueError("expected one manifest architecture entry")
    (app / "config.yaml").write_text(config, encoding="utf-8", newline="\n")
    (app / ".dockerignore").write_text(
        "*\n!run.py\n!edge.py\n!authplane_users.py\n!authplane_clients.py\n!relay-src/\n!relay-src/*.py\n!arm64-artifacts/\n!arm64-artifacts/**\n",
        encoding="ascii", newline="\n")
    copyfile(APP / "Dockerfile.arm64-full", app / "Dockerfile")
    for filename in PINS:
        copyfile(source / filename, assets / filename)
    for wheel in wheels:
        copyfile(wheel, assets / "wheels" / wheel.name)
    copyfile(lock, assets / "requirements.lock")
    (assets / "ha-wheels").mkdir()
    copyfile(ha_lock, assets / "ha-wheels" / ha_lock.name)
    copyfile(ha_wheel, assets / "ha-wheels" / ha_wheel.name)
    (assets / "SHA256SUMS").write_text("".join(
        f"{sha(path)}  {path.relative_to(assets).as_posix()}\n"
        for path in sorted(assets.rglob("*")) if path.is_file()
    ), encoding="ascii", newline="\n")
    copyfile(APP / "ARM64-TEST.md", app / "DOCS.md")
    with ZipFile(bundled_zip, "x", ZIP_DEFLATED) as archive:
        for path in sorted(app.rglob("*")):
            if path.is_file():
                archive.write(path, path.relative_to(bundle).as_posix())
    checksum.write_text(f"{sha(bundled_zip)}  {bundled_zip.name}\n", encoding="ascii")
    print("PASS signed manifest entry, release hashes, ARM64 ELF headers and four wheel hashes")
    print(checksum.read_text().strip())


if __name__ == "__main__":
    export(Path(sys.argv[1]).resolve(strict=True), *sys.argv[2:])
