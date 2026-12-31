"""Tunnel store (~/.config/wg-tray) and settings.json persistence."""

import json
import logging
import os
import tempfile

from . import APP_ID, conf

log = logging.getLogger(__name__)


def _xdg(var, fallback):
    base = os.environ.get(var) or os.path.expanduser(fallback)
    return os.path.join(base, APP_ID)


CONFIG_DIR = _xdg("XDG_CONFIG_HOME", "~/.config")
CACHE_DIR = _xdg("XDG_CACHE_HOME", "~/.cache")
TUNNELS_DIR = os.path.join(CONFIG_DIR, "tunnels")
RUNTIME_DIR = os.path.join(CACHE_DIR, "runtime")
SETTINGS_PATH = os.path.join(CONFIG_DIR, "settings.json")
LOG_PATH = os.path.join(CACHE_DIR, "wg-tray.log")
LOCK_PATH = os.path.join(CACHE_DIR, "lock")
AUTOSTART_PATH = os.path.join(
    os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config"),
    "autostart", "wg-tray.desktop",
)


def ensure_dirs():
    for path, mode in ((CONFIG_DIR, 0o700), (TUNNELS_DIR, 0o700),
                       (CACHE_DIR, 0o700), (RUNTIME_DIR, 0o700)):
        os.makedirs(path, mode=mode, exist_ok=True)


def _atomic_write(path, text, mode=0o600):
    directory = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".tmp-")
    try:
        with os.fdopen(fd, "w") as handle:
            handle.write(text)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


class Store:
    """Canonical tunnel .conf files, owned by the user (no root needed)."""

    def __init__(self, directory=TUNNELS_DIR):
        self.directory = directory
        os.makedirs(directory, mode=0o700, exist_ok=True)

    def path(self, name):
        conf.check_name(name)
        return os.path.join(self.directory, name + ".conf")

    def exists(self, name):
        return os.path.isfile(os.path.join(self.directory, name + ".conf"))

    def list(self):
        try:
            names = [f[:-5] for f in os.listdir(self.directory)
                     if f.endswith(".conf") and conf.valid_name(f[:-5])]
        except OSError:
            return []
        return sorted(names, key=str.lower)

    def read(self, name):
        with open(self.path(name), "r", encoding="utf-8") as handle:
            return handle.read()

    def write(self, name, text):
        conf.check_name(name)
        if not text.endswith("\n"):
            text += "\n"
        _atomic_write(self.path(name), text, mode=0o600)

    def delete(self, name):
        os.unlink(self.path(name))

    def duplicate(self, name, new_name):
        self.write(new_name, self.read(name))


def write_runtime(path, text):
    """Write an activation-time config (root reads it via pkexec wg-quick)."""
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    _atomic_write(path, text, mode=0o600)


class Settings:
    DEFAULT_TUNNEL = {"mode": "full", "bypass": [], "connect_on_launch": False,
                      "local_dns": False, "kill_switch": False}

    def __init__(self, path=SETTINGS_PATH):
        self.path = path
        self.data = {"tunnels": {}}
        try:
            with open(path, "r", encoding="utf-8") as handle:
                loaded = json.load(handle)
            if isinstance(loaded, dict):
                self.data = loaded
                self.data.setdefault("tunnels", {})
        except (OSError, ValueError):
            pass

    def save(self):
        os.makedirs(os.path.dirname(self.path), mode=0o700, exist_ok=True)
        _atomic_write(self.path, json.dumps(self.data, indent=2) + "\n")

    def tunnel(self, name):
        entry = dict(self.DEFAULT_TUNNEL)
        entry.update(self.data["tunnels"].get(name, {}))
        if entry.get("mode") not in ("full", "split"):
            entry["mode"] = "full"
        if not isinstance(entry.get("bypass"), list):
            entry["bypass"] = []
        return entry

    def update(self, name, **kwargs):
        entry = self.tunnel(name)
        entry.update(kwargs)
        self.data["tunnels"][name] = entry
        self.save()

    def forget(self, name):
        self.data["tunnels"].pop(name, None)
        self.save()

    def rename(self, old, new):
        if old in self.data["tunnels"]:
            self.data["tunnels"][new] = self.data["tunnels"].pop(old)
            self.save()


def autostart_enabled():
    return os.path.isfile(AUTOSTART_PATH)


def set_autostart(enabled, repo_root):
    if not enabled:
        try:
            os.unlink(AUTOSTART_PATH)
        except OSError:
            pass
        return
    os.makedirs(os.path.dirname(AUTOSTART_PATH), exist_ok=True)
    desktop = (
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=wg-tray\n"
        "Comment=WireGuard tray manager\n"
        "Exec=sh -c 'cd %s && exec python3 -m wgtray'\n"
        "Icon=%s\n"
        "Terminal=false\n"
        "X-GNOME-Autostart-enabled=true\n"
    ) % (repo_root, os.path.join(repo_root, "assets", "wg-tray-active.svg"))
    _atomic_write(AUTOSTART_PATH, desktop, mode=0o644)