from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import zipfile


ROOT = Path(__file__).resolve().parents[1]
SPEC = spec_from_file_location("relay_exporter", ROOT / "scripts/export-ha-integration.py")
EXPORTER = module_from_spec(SPEC)
SPEC.loader.exec_module(EXPORTER)


class IntegrationExportTests(unittest.TestCase):
    def test_allowlisted_tree_and_archive_exclude_app_and_test_content(self):
        with TemporaryDirectory(dir=ROOT) as temporary:
            base = Path(temporary)
            tree, archive = base / "tree", base / "integration.zip"
            EXPORTER.create_export(tree, archive)
            EXPORTER.validate_tree(tree)
            manifest = json.loads((tree / "custom_components/event_relay_forwarder/manifest.json").read_text("utf-8"))
            self.assertTrue(manifest["config_flow"])
            self.assertTrue(manifest["issue_tracker"].endswith("/issues"))
            strings = json.loads((tree / "custom_components/event_relay_forwarder/strings.json").read_text("utf-8"))
            english = json.loads((tree / "custom_components/event_relay_forwarder/translations/en.json").read_text("utf-8"))
            german = json.loads((tree / "custom_components/event_relay_forwarder/translations/de.json").read_text("utf-8"))
            self.assertEqual(strings, english)
            self.assertEqual(set(english["config"]["step"]), set(german["config"]["step"]))
            with zipfile.ZipFile(archive) as bundle:
                names = [name.removeprefix("mcp-event-relay-ha-integration/")
                         for name in bundle.namelist()]
            self.assertEqual(sorted(names), sorted(EXPORTER.TREE_FILES))
            self.assertFalse(any("ha-addon" in name or "tests/" in name or "outputs/" in name
                                 for name in names))

    def test_existing_destination_is_never_overwritten(self):
        with TemporaryDirectory(dir=ROOT) as temporary:
            base = Path(temporary)
            tree, archive = base / "tree", base / "integration.zip"
            tree.mkdir()
            with self.assertRaises(FileExistsError):
                EXPORTER.create_export(tree, archive)
            self.assertEqual(list(tree.iterdir()), [])

    def test_archive_check_detects_content_tampering(self):
        with TemporaryDirectory(dir=ROOT) as temporary:
            base = Path(temporary)
            tree, archive, altered = base / "tree", base / "integration.zip", base / "altered.zip"
            EXPORTER.create_export(tree, archive)
            with zipfile.ZipFile(archive) as source, zipfile.ZipFile(altered, "w") as target:
                for info in source.infolist():
                    payload = source.read(info.filename)
                    if info.filename.endswith("/README.md"):
                        payload += b"\nchanged\n"
                    target.writestr(info, payload)
            with self.assertRaises(ValueError):
                EXPORTER.validate_archive(altered, tree)


if __name__ == "__main__":
    unittest.main()
