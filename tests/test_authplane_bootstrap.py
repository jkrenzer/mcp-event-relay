import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ha-addon"))
import run as relay_run


class AuthPlaneBootstrapTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        root = Path(self.temporary.name)
        self.config_dir = root / "config"
        self.data_dir = root / "data"
        self.config_dir.mkdir()
        self.data_dir.mkdir()
        self.patches = [
            patch.object(relay_run, "CONFIG", self.config_dir),
            patch.object(relay_run, "DATA", self.data_dir),
        ]
        for item in self.patches:
            item.start()
        self.generated_dir = self.config_dir / "authplane-generated"
        self.generated_dir.mkdir()
        self.config = {
            "introspection_client_id": "",
            "introspection_client_secret": "",
            "credentials": [],
            "issuer": "https://issuer.example.invalid",
            "resource": "https://relay.example.invalid/mcp",
        }
        self.environment = {"AUTHPLANE_ADMIN_API_KEY": "synthetic-admin-key"}
        self.provider_config = root / "authplane.yaml"
        self.client = {
            "schema_version": 1,
            "issuer": self.config["issuer"],
            "resource": self.config["resource"],
            "resource_slug": "relay-resource",
            "client_name": "event-relay-introspection",
            "client_id": "client_synthetic_123",
            "client_secret": "S" * 47 + ".",
            "binding_state": "active",
        }
        self.remote = {
            "name": self.client["client_name"],
            "id": self.client["client_id"],
            "grant_types": ["client_credentials"],
            "token_endpoint_auth_method": "client_secret_basic",
            "scope": "relay:events",
            "status": "active",
        }

    def tearDown(self):
        for item in reversed(self.patches):
            item.stop()
        self.temporary.cleanup()

    def test_retired_notice_setting_migrates_to_info(self):
        (self.data_dir / "options.json").write_text(
            json.dumps({"log_level": "notice"}), encoding="utf-8")
        config = relay_run.options()
        self.assertEqual(config["log_level"], "info")
        self.assertTrue(config["_legacy_notice_migrated"])

    def test_default_log_level_is_info_and_other_unknown_levels_fail(self):
        (self.data_dir / "options.json").write_text("{}", encoding="utf-8")
        defaults = relay_run.options()
        self.assertEqual(defaults["log_level"], "info")
        (self.data_dir / "options.json").write_text(
            json.dumps({"log_level": "verbose"}), encoding="utf-8")
        with self.assertRaisesRegex(relay_run.AppConfigError, "Log level"):
            relay_run.options()

    def test_create_response_parser_accepts_punctuation_ending_secret(self):
        secret = b"S" * 47 + b"."
        client_id, client_secret = relay_run.parse_authplane_client_create(
            b"id=client_synthetic_123\nclient_secret=" + secret + b"\n", b"")
        self.assertEqual(client_id, "client_synthetic_123")
        self.assertEqual(client_secret, secret.decode())

    def test_create_response_parser_requires_delimiters_and_one_value(self):
        for output in (
            b"prefixid=client_synthetic_123 client_secret=" + b"S" * 48 + b" ",
            b"id:client_synthetic_123 client_secret=" + b"S" * 48,
            b"id=client_synthetic_123 client_secret:" + b"S" * 48,
            b"id=client_synthetic_123 client_secret=" + b"S" * 48 + b" client_secret=" + b"T" * 48,
        ):
            with self.assertRaises(ValueError):
                relay_run.parse_authplane_client_create(output, b"")

    def test_auto_creation_verifies_client_settings_then_binds_exact_resource(self):
        pending = self.client | {"binding_state": "pending"}
        with (patch.object(relay_run, "generated_introspection_client", side_effect=[None, pending, pending]),
              patch.object(relay_run, "authplane_resources", return_value="relay-resource"),
              patch.object(relay_run, "authplane_clients", side_effect=[[], [self.remote], [self.remote]]),
              patch.object(relay_run, "authplane_admin_json", side_effect=[
                  {"client_ids": []}, {"client_ids": [self.client["client_id"]]},
              ]),
              patch.object(relay_run, "write_generated_file") as store,
              patch.object(relay_run, "replace_generated_file") as replace,
              patch.object(relay_run, "authplane_cli", side_effect=[
                  (b"id=client_synthetic_123 client_secret=" + b"S" * 47 + b".\n", b""), (b"", b""),
              ]) as cli):
            client_id, client_secret = relay_run.resolve_introspection_credentials(
                self.config, self.provider_config, self.environment, False)

        self.assertEqual((client_id, client_secret),
                         (self.client["client_id"], self.client["client_secret"]))
        store.assert_called_once()
        self.assertEqual(json.loads(store.call_args.args[1]), pending)
        replace.assert_called_once()
        self.assertEqual(json.loads(replace.call_args.args[1]), self.client)
        self.assertEqual(cli.call_count, 2)

    def test_active_client_with_revoked_binding_is_not_reauthorized(self):
        with (patch.object(relay_run, "authplane_resources", return_value="relay-resource"),
              patch.object(relay_run, "authplane_clients", return_value=[self.remote]),
              patch.object(relay_run, "authplane_admin_json", return_value={"client_ids": []}),
              patch.object(relay_run, "authplane_cli") as cli):
            with self.assertRaisesRegex(relay_run.AppConfigError, "binding was removed"):
                relay_run.ensure_introspection_binding(
                    self.config, self.provider_config, self.environment, self.client, allow_initial_bind=False)
            cli.assert_not_called()

    def test_pending_client_can_finish_an_interrupted_initial_binding(self):
        pending = self.client | {"binding_state": "pending"}
        with (patch.object(relay_run, "authplane_resources", return_value="relay-resource"),
              patch.object(relay_run, "authplane_clients", return_value=[self.remote]),
              patch.object(relay_run, "authplane_admin_json", side_effect=[
                  {"client_ids": []}, {"client_ids": [self.client["client_id"]]},
              ]),
              patch.object(relay_run, "authplane_cli", return_value=(b"", b"")) as cli):
            relay_run.ensure_introspection_binding(
                self.config, self.provider_config, self.environment, pending, allow_initial_bind=True)
            cli.assert_called_once()

    def test_changed_client_settings_fail_closed_before_binding(self):
        changed = self.remote | {"scope": ""}
        with (patch.object(relay_run, "authplane_resources", return_value="relay-resource"),
              patch.object(relay_run, "authplane_clients", return_value=[changed]),
              patch.object(relay_run, "authplane_admin_json") as admin,
              patch.object(relay_run, "authplane_cli") as cli):
            with self.assertRaisesRegex(relay_run.AppConfigError, "grant, authentication, scope"):
                relay_run.ensure_introspection_binding(
                    self.config, self.provider_config, self.environment, self.client, allow_initial_bind=True)
            admin.assert_not_called()
            cli.assert_not_called()

    def test_custom_provider_requires_explicit_pair_before_cached_record(self):
        with patch.object(relay_run, "generated_introspection_client") as load:
            with self.assertRaisesRegex(relay_run.AppConfigError, "custom authplane.yaml"):
                relay_run.resolve_introspection_credentials(
                    self.config, self.provider_config, self.environment, True)
            load.assert_not_called()

    def test_explicit_pair_wins_and_partial_pair_fails_closed(self):
        explicit = self.config | {
            "introspection_client_id": "explicit-client",
            "introspection_client_secret": "E" * 48,
        }
        with patch.object(relay_run, "authplane_cli") as cli:
            self.assertEqual(
                relay_run.resolve_introspection_credentials(
                    explicit, self.provider_config, self.environment, False),
                ("explicit-client", "E" * 48),
            )
            cli.assert_not_called()

        with self.assertRaisesRegex(relay_run.AppConfigError, "provide both client ID and secret"):
            relay_run.resolve_introspection_credentials(
                self.config | {"introspection_client_id": "explicit-client"},
                self.provider_config, self.environment, False,
            )

    def test_structured_ha_callback_allowlist_accepts_bounded_path_patterns(self):
        options = {
            "inputs": [{"name": "homeassistant", "kind": "homeassistant-event", "enabled": False,
                        "websocket_url": "ws://homeassistant:8123/api/websocket",
                        "callback_urls": ["https://events.example.invalid/mcp/*",
                                          "https://backup.example.invalid/relay"],
                        "allowed_events": []}],
        }
        (self.data_dir / "options.json").write_text(json.dumps(options), encoding="utf-8")
        parsed = relay_run.options()
        self.assertEqual(parsed["inputs"][0]["callback_urls"], options["inputs"][0]["callback_urls"])

    def test_independent_scoped_signed_webhook_sources_are_accepted_by_app_options(self):
        options = {
            "auth_mode": "scoped_bearer",
            "bearer_grants": [
                {"owner": "radius-owner", "token": "b" * 40,
                 "sources": ["ha-radius-wake"], "events": ["relay.source.v1"]},
                {"owner": "canary-owner", "token": "c" * 40,
                 "sources": ["radius-canary"], "events": ["relay.source.v1"]},
            ],
            "webhook_inputs": [
                {"name": "ha-radius-wake", "owner": "radius-owner",
                 "events": ["ha.event"], "secret": "s" * 32, "discover_for_ha": True},
                {
                "name": "radius-canary",
                "owner": "canary-owner",
                "events": ["coding.agent.turn_stopped"],
                "secret": "t" * 32,
                "discover_for_ha": False,
                },
            ],
        }
        (self.data_dir / "options.json").write_text(json.dumps(options), encoding="utf-8")
        parsed = relay_run.options()
        self.assertEqual(parsed["webhook_inputs"], options["webhook_inputs"])
        self.assertEqual(parsed["bearer_grants"], options["bearer_grants"])
        self.assertEqual(relay_run.webhook_discovery_sources(parsed["webhook_inputs"]),
                         ("ha-radius-wake",))
        self.assertEqual(relay_run.webhook_discovery_sources([
            {"name": "radius-canary"},
        ]), ())
        self.assertEqual(relay_run.webhook_discovery_sources([
            {"name": "radius-canary", "discover_for_ha": True,
             "events": ["coding.agent.turn_stopped"]},
        ]), ())

        duplicate = options | {"webhook_inputs": options["webhook_inputs"] + [
            options["webhook_inputs"][0] | {"owner": "other-owner"},
        ]}
        (self.data_dir / "options.json").write_text(json.dumps(duplicate), encoding="utf-8")
        with self.assertRaisesRegex(relay_run.AppConfigError, "unique source name"):
            relay_run.options()

        invalid_discovery = options | {"webhook_inputs": [
            options["webhook_inputs"][0] | {"discover_for_ha": "yes"},
        ]}
        (self.data_dir / "options.json").write_text(json.dumps(invalid_discovery), encoding="utf-8")
        with self.assertRaisesRegex(relay_run.AppConfigError, "discovery toggle"):
            relay_run.options()

        duplicate_discovery = options | {"webhook_inputs": [
            options["webhook_inputs"][0],
            options["webhook_inputs"][1] | {
                "name": "second-forwarder", "owner": "second-owner",
                "events": ["ha.event"], "discover_for_ha": True,
            },
        ]}
        (self.data_dir / "options.json").write_text(json.dumps(duplicate_discovery), encoding="utf-8")
        with self.assertRaisesRegex(relay_run.AppConfigError, "at most one discovered source"):
            relay_run.options()

        manual_discovery = options | {"webhook_inputs": [
            options["webhook_inputs"][0] | {"discover_for_ha": False},
            options["webhook_inputs"][1] | {"discover_for_ha": True},
        ]}
        (self.data_dir / "options.json").write_text(json.dumps(manual_discovery), encoding="utf-8")
        with self.assertRaisesRegex(relay_run.AppConfigError, "reserved for one Forwarder source"):
            relay_run.options()

        duplicate_keys = options | {"webhook_inputs": [
            options["webhook_inputs"][0],
            options["webhook_inputs"][1] | {"secret": "s" * 32},
        ]}
        (self.data_dir / "options.json").write_text(json.dumps(duplicate_keys), encoding="utf-8")
        with self.assertRaisesRegex(relay_run.AppConfigError, "distinct signing key"):
            parsed = relay_run.options()
            relay_run.resolve_webhook_keys(parsed["webhook_inputs"])

        (self.config_dir / "shared-source.key").write_text("s" * 32, encoding="ascii")
        duplicate_inline_and_file = options | {"webhook_inputs": [
            options["webhook_inputs"][0],
            options["webhook_inputs"][1] | {"secret": "", "secret_file": "shared-source.key"},
        ]}
        (self.data_dir / "options.json").write_text(json.dumps(duplicate_inline_and_file), encoding="utf-8")
        with self.assertRaisesRegex(relay_run.AppConfigError, "distinct signing key"):
            parsed = relay_run.options()
            relay_run.resolve_webhook_keys(parsed["webhook_inputs"])

        too_many = options | {"webhook_inputs": options["webhook_inputs"] * 9}
        (self.data_dir / "options.json").write_text(json.dumps(too_many), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "oversized structured app settings"):
            relay_run.options()

    def test_source_capacity_includes_active_home_assistant_input(self):
        with self.assertRaisesRegex(relay_run.AppConfigError, "share a 16-source limit"):
            relay_run.ensure_source_capacity([{}] * 16, True)
        relay_run.ensure_source_capacity([{}] * 16, False)

    def test_options_validate_webhook_key_reference_without_reading_secret(self):
        options = {
            "auth_mode": "scoped_bearer",
            "bearer_grants": [{"owner": "relay-owner", "token": "b" * 40,
                               "sources": ["forwarder"], "events": ["relay.source.v1"]}],
            "webhook_inputs": [{"name": "forwarder", "owner": "relay-owner",
                                "events": ["ha.event"], "secret": "s" * 32}],
        }
        (self.data_dir / "options.json").write_text(json.dumps(options), encoding="utf-8")
        with patch.object(relay_run, "credential_bytes", side_effect=AssertionError("secret read too early")):
            self.assertEqual(relay_run.options()["webhook_inputs"], options["webhook_inputs"])

    def test_disabled_structured_ha_input_does_not_block_same_webhook_source_name(self):
        options = {
            "auth_mode": "scoped_bearer",
            "bearer_grants": [{"owner": "relay-owner", "token": "b" * 40,
                               "sources": ["homeassistant"], "events": ["relay.source.v1"]}],
            "webhook_inputs": [{"name": "homeassistant", "owner": "relay-owner",
                                "events": ["ha.event"], "secret": "s" * 32}],
            "inputs": [{"name": "homeassistant", "kind": "homeassistant-event",
                        "enabled": False, "allowed_events": [],
                        "websocket_url": "ws://homeassistant:8123/api/websocket"}],
        }
        (self.data_dir / "options.json").write_text(json.dumps(options), encoding="utf-8")
        parsed = relay_run.options()
        self.assertEqual(parsed["webhook_inputs"][0]["name"], "homeassistant")
        self.assertFalse(parsed["ha_events_enabled"])

    def test_active_structured_ha_input_rejects_same_webhook_source_name(self):
        options = {
            "auth_mode": "scoped_bearer",
            "bearer_grants": [{"owner": "relay-owner", "token": "b" * 40,
                               "sources": ["homeassistant"], "events": ["relay.source.v1"]}],
            "webhook_inputs": [{"name": "homeassistant", "owner": "relay-owner",
                                "events": ["ha.event"], "secret": "s" * 32}],
            "inputs": [{"name": "homeassistant", "kind": "homeassistant-event",
                        "enabled": True, "owner": "relay-owner", "token": "h" * 40,
                        "allowed_events": ["state_changed"],
                        "callback_urls": ["https://events.example.invalid/mcp/*"]}],
        }
        (self.data_dir / "options.json").write_text(json.dumps(options), encoding="utf-8")
        with self.assertRaisesRegex(relay_run.AppConfigError, "cannot reuse the Home Assistant input source name"):
            relay_run.options()

    def test_existing_single_callback_option_remains_accepted(self):
        legacy = {"name": "homeassistant", "kind": "homeassistant-event", "enabled": False,
                  "websocket_url": "ws://homeassistant:8123/api/websocket",
                  "callback_url": "https://events.example.invalid/mcp?key=synthetic",
                  "allowed_events": []}
        (self.data_dir / "options.json").write_text(json.dumps({"inputs": [legacy]}), encoding="utf-8")
        parsed = relay_run.options()
        self.assertEqual(parsed["inputs"][0]["callback_url"], legacy["callback_url"])
        self.assertNotIn("callback_urls", parsed["inputs"][0])

    def test_structured_ha_callback_allowlist_rejects_unbounded_patterns(self):
        options = {"inputs": [{"name": "homeassistant", "kind": "homeassistant-event", "enabled": False,
                               "callback_urls": ["https://*.example.invalid/*"], "allowed_events": []}]}
        (self.data_dir / "options.json").write_text(json.dumps(options), encoding="utf-8")
        with self.assertRaisesRegex(relay_run.AppConfigError, "Allowed callback URLs"):
            relay_run.options()


if __name__ == "__main__":
    unittest.main()
