"""Build a strict integration-only Marketplace tree and deterministic ZIP."""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import shutil
import stat
import zipfile

ROOT = Path(__file__).resolve().parents[1]
TREE_FILES = (
    "README.md",
    "hacs.json",
    "LICENSE",
    "custom_components/event_relay_forwarder/__init__.py",
    "custom_components/event_relay_forwarder/config_flow.py",
    "custom_components/event_relay_forwarder/const.py",
    "custom_components/event_relay_forwarder/discovery.py",
    "custom_components/event_relay_forwarder/manifest.json",
    "custom_components/event_relay_forwarder/payload.py",
    "custom_components/event_relay_forwarder/runtime.py",
    "custom_components/event_relay_forwarder/sender.py",
    "custom_components/event_relay_forwarder/strings.json",
    "custom_components/event_relay_forwarder/translations/de.json",
    "custom_components/event_relay_forwarder/translations/en.json",
)
SOURCE_FILES = {
    "README.md": "marketplace/README.md",
    "hacs.json": "marketplace/hacs.json",
    "LICENSE": "LICENSE",
    **{path: path for path in TREE_FILES if path.startswith("custom_components/")},
}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_tree(destination: Path) -> None:
    actual = sorted(path.relative_to(destination).as_posix()
                    for path in destination.rglob("*") if path.is_file())
    if actual != sorted(TREE_FILES):
        raise ValueError("export contains missing or unapproved files")
    for relative, source_relative in SOURCE_FILES.items():
        source, exported = ROOT / source_relative, destination / relative
        if source.is_symlink() or exported.is_symlink() or sha256(source) != sha256(exported):
            raise ValueError(f"export differs from its reviewed source: {relative}")
    manifest = (destination / "custom_components/event_relay_forwarder/manifest.json").read_text("utf-8")
    import json
    data = json.loads(manifest)
    required = {"domain", "name", "codeowners", "config_flow", "documentation",
                "issue_tracker", "integration_type", "iot_class", "version"}
    if (set(data) != required or data.get("domain") != "event_relay_forwarder"
            or not data.get("version") or not data.get("codeowners")):
        raise ValueError("integration manifest is invalid")
    if json.loads((destination / "hacs.json").read_text("utf-8")) != {"name": data["name"]}:
        raise ValueError("HACS metadata does not match the integration manifest")


def validate_archive(archive: Path, destination: Path) -> None:
    prefix = "mcp-event-relay-ha-integration/"
    with zipfile.ZipFile(archive) as bundle:
        infos = bundle.infolist()
        names = [info.filename for info in infos]
        expected = [prefix + relative for relative in TREE_FILES]
        if sorted(names) != sorted(expected) or len(names) != len(set(names)):
            raise ValueError("archive contains missing or unapproved paths")
        for info in infos:
            mode = info.external_attr >> 16
            if info.is_dir() or stat.S_ISLNK(mode) or not stat.S_ISREG(mode):
                raise ValueError("archive member type is not an allowed regular file")
            relative = info.filename.removeprefix(prefix)
            digest = hashlib.sha256(bundle.read(info)).hexdigest()
            if digest != sha256(destination / relative):
                raise ValueError(f"archive content differs from the reviewed export: {relative}")


def create_export(destination: Path, archive: Path) -> None:
    if destination.exists() or archive.exists():
        raise FileExistsError("export destination already exists; choose a fresh path")
    if destination.resolve().is_relative_to(ROOT) is False:
        raise ValueError("export tree must remain under the Relay checkout")
    if archive.resolve().is_relative_to(ROOT) is False:
        raise ValueError("export archive must remain under the Relay checkout")
    destination.mkdir(parents=True)
    try:
        for relative, source_relative in SOURCE_FILES.items():
            source = ROOT / source_relative
            if not source.is_file() or source.is_symlink():
                raise ValueError(f"approved export source is missing or unsafe: {relative}")
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
        validate_tree(destination)
        archive.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED,
                             compresslevel=9) as bundle:
            for relative in TREE_FILES:
                info = zipfile.ZipInfo(f"mcp-event-relay-ha-integration/{relative}",
                                       date_time=(2026, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = (stat.S_IFREG | 0o644) << 16
                bundle.writestr(info, (destination / relative).read_bytes())
        validate_archive(archive, destination)
    except Exception:
        # Leave a partial tree in place for inspection rather than deleting it.
        raise


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tree", type=Path, default=ROOT / "outputs/ha-integration-export-0.1.0-final")
    parser.add_argument("--zip", type=Path, default=ROOT / "outputs/event-relay-forwarder-0.1.0-final.zip")
    parser.add_argument("--check", action="store_true", help="validate an existing export tree and ZIP")
    args = parser.parse_args()
    if args.check:
        validate_tree(args.tree)
        validate_archive(args.zip, args.tree)
    else:
        create_export(args.tree, args.zip)
    print(f"PASS integration-only export: {args.tree}")
    print(f"PASS integration-only archive: {args.zip} ({sha256(args.zip)})")


if __name__ == "__main__":
    main()
