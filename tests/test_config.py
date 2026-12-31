"""Tests for the tunnel store and settings persistence (temp dirs)."""

import os
import stat
import tempfile
import unittest

from wgtray import config
from wgtray.conf import ConfError


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = config.Store(directory=self.tmp.name)

    def test_write_read_permissions(self):
        self.store.write("wg0", "[Interface]\n")
        path = self.store.path("wg0")
        mode = stat.S_IMODE(os.stat(path).st_mode)
        self.assertEqual(mode, 0o600)
        self.assertEqual(self.store.read("wg0"), "[Interface]\n")

    def test_list_sorted_and_filtered(self):
        for name in ("beta", "Alpha", "wg0"):
            self.store.write(name, "x")
        with open(os.path.join(self.tmp.name, "invalid name.conf"), "w") as f:
            f.write("x")
        with open(os.path.join(self.tmp.name, "notes.txt"), "w") as f:
            f.write("x")
        self.assertEqual(self.store.list(), ["Alpha", "beta", "wg0"])

    def test_bad_name_rejected(self):
        with self.assertRaises(ConfError):
            self.store.write("bad name", "x")

    def test_duplicate_and_delete(self):
        self.store.write("a", "content")
        self.store.duplicate("a", "b")
        self.assertEqual(self.store.read("b"), "content\n")
        self.store.delete("a")
        self.assertFalse(self.store.exists("a"))
        self.assertTrue(self.store.exists("b"))


class SettingsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "settings.json")

    def test_defaults(self):
        settings = config.Settings(path=self.path)
        entry = settings.tunnel("anything")
        self.assertEqual(entry, {"mode": "full", "bypass": [], "connect_on_launch": False,
                                 "local_dns": False, "kill_switch": False})

    def test_update_persists(self):
        settings = config.Settings(path=self.path)
        settings.update("warp", mode="split", bypass=["203.0.113.7"])
        reloaded = config.Settings(path=self.path)
        entry = reloaded.tunnel("warp")
        self.assertEqual(entry["mode"], "split")
        self.assertEqual(entry["bypass"], ["203.0.113.7"])

    def test_invalid_mode_normalized(self):
        settings = config.Settings(path=self.path)
        settings.update("x", mode="bogus")
        self.assertEqual(config.Settings(path=self.path).tunnel("x")["mode"], "full")

    def test_rename_and_forget(self):
        settings = config.Settings(path=self.path)
        settings.update("old", mode="split")
        settings.rename("old", "new")
        self.assertEqual(settings.tunnel("new")["mode"], "split")
        settings.forget("new")
        self.assertNotIn("new", settings.data["tunnels"])


if __name__ == "__main__":
    unittest.main()