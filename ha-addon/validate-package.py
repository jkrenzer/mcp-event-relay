"""Offline app contract and staged-input check. Does not launch Supervisor."""
from hashlib import file_digest
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from unittest.mock import patch

import yaml

import run

ROOT = Path(__file__).resolve().parent


def sha(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def validate_manifest():
    data = yaml.safe_load((ROOT / "config.yaml").read_text(encoding="utf-8"))
    for field in ("name", "description", "slug", "version"):
        assert isinstance(data[field], str) and data[field], field
    assert re.fullmatch(r"[a-z0-9_]+", data["slug"])
    assert data["arch"] == ["amd64", "aarch64"]
    assert data["startup"] == "application" and data["boot"] == "manual"
    assert data["host_network"] is False and data["ingress"] is False
    assert data["ports"] == {"8766/tcp": None}
    assert set(data["ports"]) == set(data["ports_description"])
    assert not set(data) & {"privileged", "full_access", "map", "host_pid", "docker_api",
                            "hassio_api", "homeassistant_api", "devices"}
    options, schema = data["options"], data["schema"]
    assert options.keys() == schema.keys()
    for key, rule in schema.items():
        value = options[key]
        if rule == "bool":
            assert value is False, key
        elif rule == ['str']:
            assert value == [], key
        elif rule.startswith("match(") and rule.endswith(")"):
            assert value == "" and re.fullmatch(rule[6:-1], value), key
        elif rule == "list(disabled|bearer|oauth)":
            assert value == "disabled", key
        else:
            raise AssertionError(f"unreviewed option rule {key}")
    repo = yaml.safe_load((ROOT.parent / "repository.yaml").read_text(encoding="utf-8"))
    assert repo["name"] == "Event Relay Test Apps"
    labels = yaml.safe_load((ROOT / "translations/en.yaml").read_text(encoding="utf-8"))
    assert labels["configuration"].keys() == options.keys()
    assert labels["network"].keys() == data["ports"].keys()
    assert all(isinstance(description, str) and description for description in labels["network"].values())
    assert all(item["name"] and item["description"]
               for item in labels["configuration"].values())
    with TemporaryDirectory() as work, patch.object(run, "DATA", Path(work)):
        (Path(work) / "options.json").write_text(json.dumps(options), encoding="utf-8")
        assert run.options() == options
        enabled_empty = options | {"ha_events_enabled": True}
        run.DATA.joinpath("options.json").write_text(json.dumps(enabled_empty), encoding="utf-8")
        assert run.options() == enabled_empty
        for changes in ({"resource": "http://relay.internal/mcp"}, {"owner": "bad owner"},
                        {"tunnel_id": "wrong"}, {"edge_oauth": True}, {"auth_mode": "oauth"},
                        {"tunnel": True}, {"edge_mcp": True}, {"ha_allowed_events": ["*"]},
                        {"ha_events_enabled": True, "ha_allowed_events": ["relay_test"]}):
            run.DATA.joinpath("options.json").write_text(json.dumps(options | changes), encoding="utf-8")
            try:
                run.options()
            except ValueError:
                pass
            else:
                raise AssertionError(f"invalid option combination accepted: {tuple(changes)}")
    print("PASS documented app manifest fields and Supervisor-shaped options import")


def validate_stage():
    stage = ROOT / "staged"
    assert sha(stage / "authserver_0.2.4_linux_amd64.tar.gz") == (
        "35eb96366fef2bb5533b426550aad04277853dbbcff9576be7832358d197c795")
    assert sha(stage / "tunnel-LICENSE") == (
        "f4c1d7ba32ef5bcf5cf03e2eefec5825ebafedf50fa330a36700a49c605c1ef4")
    lock = (stage / "authplane-linux-cp314.lock").read_text(encoding="ascii")
    assert lock == (ROOT.parent / "tools/authplane-linux-cp314.lock").read_text(encoding="ascii")
    expected = set(re.findall(r"--hash=sha256:([a-f0-9]{64})", lock))
    wheels = list((stage / "wheels").iterdir())
    assert len(wheels) == len(expected) == 4 and all(wheel.suffix == ".whl" for wheel in wheels)
    assert {sha(wheel) for wheel in wheels} == expected
    source = ROOT.parent / "event_relay"
    actual = list((stage / "event_relay").iterdir())
    assert all(path.is_file() and path.suffix == ".py" for path in actual)
    assert {path.name: sha(path) for path in actual} == {
        path.name: sha(path) for path in source.glob("*.py")}
    print("PASS complete staged build inputs match the reviewed source and artifact pins")


if __name__ == "__main__":
    validate_manifest()
    assert {path.name: sha(path) for path in (ROOT / "relay-src").glob("*.py")} == {
        path.name: sha(path) for path in (ROOT.parent / "event_relay").glob("*.py")}
    if (ROOT / "staged").exists():
        validate_stage()
