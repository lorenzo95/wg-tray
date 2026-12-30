"""X25519 key generation via the unprivileged `wg` tool (wireguard-tools)."""

import shutil
import subprocess


class KeysError(RuntimeError):
    pass


def _wg():
    path = shutil.which("wg")
    if not path:
        raise KeysError("The 'wg' tool was not found. Install wireguard-tools.")
    return path


def genkey():
    try:
        res = subprocess.run(
            [_wg(), "genkey"], capture_output=True, text=True, timeout=10
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise KeysError("wg genkey failed: %s" % exc)
    if res.returncode != 0 or not res.stdout.strip():
        raise KeysError("wg genkey failed: %s" % res.stderr.strip())
    return res.stdout.strip()


def pubkey(private_key):
    try:
        res = subprocess.run(
            [_wg(), "pubkey"], input=private_key + "\n",
            capture_output=True, text=True, timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise KeysError("wg pubkey failed: %s" % exc)
    if res.returncode != 0 or not res.stdout.strip():
        raise KeysError("wg pubkey failed: %s" % res.stderr.strip())
    return res.stdout.strip()


def generate_keypair():
    priv = genkey()
    return priv, pubkey(priv)