import json
from pathlib import Path
import tempfile
import unittest
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ha-addon"))

from authplane_clients import ClientSyncError, sync_clients, validate_entries


class FakeAuthPlane:
    def __init__(self):
        self.clients = {}
        self.calls = []
        self.next_id = 1
        self.fail_after_create = False

    def __call__(self, method, path, body=None):
        self.calls.append((method, path, body))
        if path.startswith("/admin/clients?") and method == "GET":
            return list(self.clients.values())
        client_id = path.rsplit("/", 1)[-1]
        if path.endswith("/suspend") or path.endswith("/reactivate"):
            client_id = path.split("/")[-2]
        if path == "/admin/clients" and method == "POST":
            client_id = f"relay-client-{self.next_id:08d}"
            self.next_id += 1
            self.clients[client_id] = {
                "id": client_id, "name": body["client_name"],
                "registration_source": "admin", "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code"], "response_types": ["code"],
                "scope": "relay:events", "agent": False, "status": "active",
                "redirect_uris": body["redirect_uris"],
            }
            if self.fail_after_create:
                self.fail_after_create = False
                raise OSError("synthetic response lost")
            return {"client_id": client_id, "client_secret": "never persisted"}
        if method == "GET":
            return self.clients[client_id]
        if method == "PATCH" and path.endswith("/suspend"):
            self.clients[client_id]["status"] = "suspended"
            return {"status": "suspended"}
        if method == "PATCH" and path.endswith("/reactivate"):
            self.clients[client_id]["status"] = "active"
            return {"status": "active"}
        if method == "PATCH":
            self.clients[client_id].update(body)
            return self.clients[client_id]
        if method == "DELETE":
            self.clients.pop(client_id)
            return None
        raise AssertionError((method, path))


class OAuthClientSyncTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / "private" / "managed-oauth-clients.json"
        self.path.parent.mkdir(mode=0o700)
        self.api = FakeAuthPlane()
        self.entry = {"name": "chatgpt-web", "enabled": True, "remove": False,
                      "redirect_uris": ["https://chatgpt.example.invalid/connector/oauth/test"]}

    def test_create_public_pkce_client_and_update_exact_redirect(self):
        result = sync_clients(self.path, [self.entry], self.api)
        client_id = result["chatgpt-web"]
        client = self.api.clients[client_id]
        self.assertEqual(client["token_endpoint_auth_method"], "none")
        self.assertEqual(client["grant_types"], ["authorization_code"])
        self.assertEqual(client["response_types"], ["code"])
        self.assertEqual(client["scope"], "relay:events")
        state = json.loads(self.path.read_text(encoding="utf-8"))
        self.assertNotIn("client_secret", state)
        self.assertEqual(state["clients"]["chatgpt-web"]["client_id"], client_id)

        changed = self.entry | {"redirect_uris": ["https://chatgpt.example.invalid/connector/oauth/next"]}
        self.assertEqual(sync_clients(self.path, [changed], self.api)["chatgpt-web"], client_id)
        self.assertEqual(client["redirect_uris"], changed["redirect_uris"])
        self.assertEqual(sum(call[0] == "POST" for call in self.api.calls), 1)

    def test_disable_reactivate_and_explicit_nonforced_removal(self):
        client_id = sync_clients(self.path, [self.entry], self.api)["chatgpt-web"]
        disabled = self.entry | {"enabled": False}
        sync_clients(self.path, [disabled], self.api)
        self.assertEqual(self.api.clients[client_id]["status"], "suspended")
        sync_clients(self.path, [self.entry], self.api)
        self.assertEqual(self.api.clients[client_id]["status"], "active")
        remove = self.entry | {"enabled": False, "remove": True, "redirect_uris": []}
        self.assertEqual(sync_clients(self.path, [remove], self.api), {})
        self.assertNotIn(client_id, self.api.clients)
        self.assertIn(("DELETE", "/admin/clients/" + client_id, None), self.api.calls)

    def test_pending_create_recovers_without_duplicate_after_lost_response(self):
        self.api.fail_after_create = True
        with self.assertRaises(OSError):
            sync_clients(self.path, [self.entry], self.api)
        pending = json.loads(self.path.read_text(encoding="utf-8"))
        self.assertTrue(pending["clients"]["chatgpt-web"]["pending"])
        result = sync_clients(self.path, [self.entry], self.api)
        self.assertEqual(len(self.api.clients), 1)
        self.assertEqual(result["chatgpt-web"], next(iter(self.api.clients)))

    def test_pending_recovery_does_not_adopt_client_with_different_redirect(self):
        self.api.fail_after_create = True
        with self.assertRaises(OSError):
            sync_clients(self.path, [self.entry], self.api)
        client = next(iter(self.api.clients.values()))
        original = list(client["redirect_uris"])
        client["redirect_uris"] = ["https://other.example.invalid/callback"]
        calls_before = len(self.api.calls)
        with self.assertRaisesRegex(ClientSyncError, "does not match configured redirects"):
            sync_clients(self.path, [self.entry], self.api)
        self.assertEqual(client["redirect_uris"], ["https://other.example.invalid/callback"])
        self.assertFalse(any(call[0] == "PATCH" for call in self.api.calls[calls_before:]))
        self.assertNotEqual(original, client["redirect_uris"])

    def test_unmanaged_or_changed_client_is_never_adopted_or_repaired(self):
        display_name = "Event Relay managed - chatgpt-web [relay-" + "a" * 32 + "]"
        manual_id = "manual-client-123"
        self.path.write_text(json.dumps({"schema_version": 1, "clients": {
            "chatgpt-web": {"pending": True, "client_name": display_name,
                            "redirect_uris": self.entry["redirect_uris"]},
        }}), encoding="utf-8")
        self.path.chmod(0o600)
        self.api.clients[manual_id] = {
            "id": manual_id, "name": display_name, "registration_source": "admin",
            "token_endpoint_auth_method": "none", "grant_types": ["authorization_code"],
            "response_types": ["code"], "scope": "relay:events", "agent": False,
            "status": "active", "redirect_uris": ["https://other.example.invalid/callback"],
        }
        with self.assertRaisesRegex(ClientSyncError, "does not match configured redirects"):
            sync_clients(self.path, [self.entry], self.api)
        self.assertEqual(self.api.clients[manual_id]["redirect_uris"],
                         ["https://other.example.invalid/callback"])
        self.assertFalse(any(call[0] == "PATCH" for call in self.api.calls))

        self.api.clients.clear()
        self.path.unlink()
        client_id = sync_clients(self.path, [self.entry], self.api)["chatgpt-web"]
        self.api.clients[client_id]["token_endpoint_auth_method"] = "client_secret_post"
        with self.assertRaisesRegex(ClientSyncError, "security settings changed"):
            sync_clients(self.path, [self.entry | {"redirect_uris": ["https://new.example.invalid/cb"]}], self.api)
        self.assertEqual(self.api.clients[client_id]["redirect_uris"], self.entry["redirect_uris"])

    def test_omitted_entry_is_preserved_and_invalid_redirects_fail(self):
        client_id = sync_clients(self.path, [self.entry], self.api)["chatgpt-web"]
        self.assertEqual(sync_clients(self.path, [], self.api)["chatgpt-web"], client_id)
        for uri in ("http://chatgpt.example.invalid/cb", "https://*.example.invalid/cb",
                    "https://chatgpt.example.invalid/a/../b", "https://chatgpt.example.invalid/cb#fragment"):
            with self.subTest(uri=uri), self.assertRaises(ClientSyncError):
                validate_entries([self.entry | {"redirect_uris": [uri]}])


if __name__ == "__main__":
    unittest.main()
