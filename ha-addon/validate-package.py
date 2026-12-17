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


class UniqueKeyLoader(yaml.SafeLoader):
    pass


def unique_mapping(loader, node, deep=False):
    loader.flatten_mapping(node)
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise ValueError(f"duplicate YAML key: {key}")
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


UniqueKeyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, unique_mapping)


def load_yaml(path):
    return yaml.load(path.read_text(encoding="utf-8"), Loader=UniqueKeyLoader)


def sha(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def validate_manifest():
    data = load_yaml(ROOT / "config.yaml")
    for field in ("name", "description", "slug", "version"):
        assert isinstance(data[field], str) and data[field], field
    assert re.fullmatch(r"[a-z0-9_]+", data["slug"])
    assert data["arch"] == ["amd64", "aarch64"]
    assert data["startup"] == "application" and data["boot"] == "manual"
    assert data["host_network"] is False and data["ingress"] is False
    assert data["ports"] == {"8766/tcp": None, "9001/tcp": None}
    assert set(data["ports"]) == set(data["ports_description"])
    assert data["map"] == [{"type": "app_config", "read_only": False}]
    assert not set(data) & {"privileged", "full_access", "host_pid", "docker_api",
                            "hassio_api", "homeassistant_api", "devices"}
    for dockerfile in ("Dockerfile", "Dockerfile.full", "Dockerfile.arm64-full"):
        text = (ROOT / dockerfile).read_text(encoding="utf-8")
        assert "authplane_clients.py" in text, dockerfile
    for ignore in (".dockerignore", "Dockerfile.full.dockerignore"):
        assert "!authplane_clients.py" in (ROOT / ignore).read_text(encoding="utf-8"), ignore
    assert '"authplane_clients.py"' in (ROOT / "export-arm64.py").read_text(encoding="utf-8")
    options, schema = data["options"], data["schema"]
    assert options.keys() == schema.keys()
    for key, rule in schema.items():
        value = options[key]
        if rule == "bool":
            assert value is False, key
        elif rule == "password?":
            assert value == "", key
        elif isinstance(rule, list) and len(rule) == 1:
            assert isinstance(value, list) and isinstance(rule[0], (dict, str)), key
            if key == "inputs":
                assert value == [{"name": "homeassistant", "kind": "homeassistant-event",
                                  "enabled": False, "websocket_url": run.SUPERVISOR_HA_WS,
                                  "callback_url": "", "callback_urls": [],
                                  "allowed_events": []}]
            else:
                assert value == [], key
        elif rule.startswith("match(") and rule.endswith(")"):
            assert value == "" and re.fullmatch(rule[6:-1], value), key
        elif rule == "list(debug|info|notice|warning|error)":
            assert value == "notice", key
        elif rule == "list(disabled|bearer|scoped_bearer|oauth)":
            assert value == "disabled", key
        else:
            raise AssertionError(f"unreviewed option rule {key}")
    repo = load_yaml(ROOT.parent / "repository.yaml")
    assert repo["name"] == "Event Relay Test Apps"
    labels = load_yaml(ROOT / "translations/en.yaml")
    assert labels["configuration"].keys() == options.keys()
    assert labels["network"].keys() == data["ports"].keys()
    assert all(isinstance(description, str) and description for description in labels["network"].values())
    assert all(item["name"] and item["description"]
               for item in labels["configuration"].values())
    input_fields = labels["configuration"]["inputs"]["fields"]
    assert input_fields["callback_urls"]["name"]
    assert "path prefixes" in input_fields["callback_urls"]["description"]
    assert "hostname wildcards are not allowed" in input_fields["callback_urls"]["description"].lower()
    assert "deprecated" in input_fields["callback_url"]["name"].lower()
    for key, rule in schema.items():
        if isinstance(rule, list) and isinstance(rule[0], dict):
            fields = labels["configuration"][key]["fields"]
            assert fields.keys() == rule[0].keys(), key
            assert all(item["name"] and item["description"] for item in fields.values()), key
    with TemporaryDirectory() as work, patch.object(run, "DATA", Path(work)):
        (Path(work) / "options.json").write_text(json.dumps(options), encoding="utf-8")
        assert all(run.options()[key] == value for key, value in options.items())
        config_dir = Path(work) / "config"
        config_dir.mkdir()
        with patch.object(run, "CONFIG", config_dir):
            (config_dir / "relay-bearer").write_bytes(b"c" * 32)
            (Path(work) / "relay-bearer").write_bytes(b"l" * 32)
            assert run.secret(options, "relay-bearer") == b"c" * 32
        private = Path(work) / "authplane-private"
        private.mkdir()
        (Path(work) / "relay-bearer").write_bytes(b"f" * 32)
        assert run.secret(options, "relay-bearer") == b"f" * 32
        assert run.secret(options | {"relay_bearer": "x" * 32}, "relay-bearer") == b"x" * 32
        from unittest.mock import patch as patch_secret

        with patch_secret.object(run, "generated_secret", return_value=Path(work) / "relay-bearer") as generate:
            assert run.secret(options, "authplane-admin-key", generate=True) == b"f" * 32
            generate.assert_called_once_with("authplane-admin-key")
        enabled_empty = options | {"ha_events_enabled": True, "inputs": []}
        run.DATA.joinpath("options.json").write_text(json.dumps(enabled_empty), encoding="utf-8")
        assert run.options()["ha_events_enabled"]
        grant = {"owner": "fixture-user", "token_file": "relay-bearer",
                 "sources": ["fixture-ha"], "events": ["relay.source.v1"]}
        source = {"name": "fixture-ha", "kind": "homeassistant-event", "enabled": True,
                  "owner": "fixture-user", "token": "synthetic",
                  "callback_url": "https://legacy.example.invalid/relay/callback",
                  "callback_urls": ["https://receiver.example.invalid/events/*",
                                    "https://backup.example.invalid/callback"],
                  "allowed_events": ["relay_test"]}
        structured = options | {"auth_mode": "scoped_bearer", "bearer_grants": [grant], "inputs": [source]}
        run.DATA.joinpath("options.json").write_text(json.dumps(structured), encoding="utf-8")
        parsed = run.options()
        assert (parsed["owner"] == "fixture-user" and parsed["ha_allowed_events"] == ["relay_test"]
                and parsed["ha_callback_url"] == source["callback_url"]
                and parsed["inputs"][0]["callback_urls"] == source["callback_urls"])
        assert run.credential_bytes(grant, "token", "token_file", 256) == b"f" * 32
        assert run.credential_bytes(source, "token", "token_file", 1024) == b"synthetic"
        for changes in (
            {"bearer_grants": [grant | {"token": "x" * 32}]},
            {"bearer_grants": [grant | {"token_file": "../relay-bearer"}]},
            {"bearer_grants": [grant, grant]},
            {"inputs": [source | {"kind": "mqtt"}]},
            {"credentials": [{"name": "tunnel_runtime_key", "value": "a", "file": "key"}]},
        ):
            run.DATA.joinpath("options.json").write_text(json.dumps(structured | changes), encoding="utf-8")
            try:
                run.options()
            except ValueError:
                pass
            else:
                raise AssertionError(f"ambiguous structured options accepted: {tuple(changes)}")
        for changes in ({"resource": "http://relay.internal/mcp"}, {"owner": "bad owner"},
                        {"tunnel_id": "wrong"}, {"edge_oauth": True}, {"auth_mode": "oauth"},
                        {"tunnel": True}, {"edge_mcp": True}, {"ha_allowed_events": ["*"]},
                        {"ha_events_enabled": True, "ha_allowed_events": ["relay_test"]}):
            run.DATA.joinpath("options.json").write_text(json.dumps(options | {"inputs": []} | changes), encoding="utf-8")
            try:
                run.options()
            except ValueError:
                pass
            else:
                raise AssertionError(f"invalid option combination accepted: {tuple(changes)}")
        # AuthPlane subjects are opaque and can begin with base64url punctuation.
        managed = {"fixture-user": {"enabled": True, "email": "user@example.invalid", "password": b"synthetic"}}
        subject = "-fixture-subject-12345"
        def admin_fixture(_key, method, _path, body):
            if method == "GET":
                return []
            assert method == "POST"
            return {"id": subject, "name": body["name"], "email": body["email"],
                    "role": "user", "provider": "local", "status": "active"}
        with patch("authplane_users.admin_request", side_effect=admin_fixture):
            subjects, blocked = run.sync_users(Path(work) / "managed-users.json", managed, "synthetic")
        assert subjects == {"fixture-user": subject} and blocked == set()
        wrong_event = {"name": "chatgpt", "email": "test@example.invalid", "enabled": False,
                       "sources": ["homeassistant"], "events": ["relay_test"]}
        cases = [
            (options | {"oauth_users": [wrong_event]}, "Allowed Relay event types"),
            (options | {"auth_mode": "oauth", "authplane": True}, "Canonical MCP resource URL"),
            (structured | {"inputs": [source | {"websocket_url": "ws://untrusted.internal/api/websocket"}]},
             "Home Assistant connection"),
            (structured | {"inputs": [source | {"callback_urls": ["https://*.example.invalid/*"]}]},
             "Allowed callback URLs"),
            (structured | {"inputs": [source | {"callback_url": "", "callback_urls": []}]},
             "Allowed callback URLs"),
        ]
        for data, expected in cases:
            run.DATA.joinpath("options.json").write_text(json.dumps(data), encoding="utf-8")
            try:
                run.options()
            except run.AppConfigError as exc:
                assert expected in str(exc) and "untrusted.internal" not in str(exc), exc
            else:
                raise AssertionError(f"expected configuration feedback for {expected}")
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
