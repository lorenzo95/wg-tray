"""wg-quick control via pkexec, plus unprivileged interface polling.

The tray never prompts for authentication on its own: state polling uses
`ip link` (no root). pkexec fires only for explicit up/down/show actions.
"""

import json
import logging
import os
import subprocess

log = logging.getLogger(__name__)

# Generous: the polkit agent waits for the user to type a password.
AUTH_TIMEOUT = 300


def active_interfaces():
    """Names of live wireguard interfaces, without root. [] on any error."""
    try:
        res = subprocess.run(
            ["ip", "-j", "link", "show", "type", "wireguard"],
            capture_output=True, text=True, timeout=10,
        )
        if res.returncode != 0:
            return []
        links = json.loads(res.stdout or "[]")
        return [link["ifname"] for link in links if link.get("ifname")]
    except (OSError, subprocess.TimeoutExpired, ValueError, KeyError) as exc:
        log.warning("interface poll failed: %s", exc)
        return []


def _pkexec(args, stdin=None):
    try:
        return subprocess.run(
            ["pkexec"] + args, capture_output=True, text=True,
            timeout=AUTH_TIMEOUT, input=stdin,
        )
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(args, 124, "", "Timed out waiting for authentication.")
    except OSError as exc:
        return subprocess.CompletedProcess(args, 127, "", str(exc))


def up(runtime_conf_path):
    """Bring a tunnel up using its rendered runtime config."""
    return _pkexec(["wg-quick", "up", runtime_conf_path])


def down(runtime_conf_path):
    """Tear down using the same runtime config so PostDown matches PostUp."""
    return _pkexec(["wg-quick", "down", runtime_conf_path])


def shell(script, stdin=None):
    """Run a root shell snippet; used to combine wg-quick + nft in one prompt."""
    return _pkexec(["sh", "-c", script], stdin=stdin)


def show():
    return _pkexec(["wg", "show"])


def friendly_error(result):
    """Turn a pkexec/wg-quick failure into a readable message."""
    text = (result.stderr or result.stdout or "").strip()
    if result.returncode == 124:
        return "Timed out waiting for authentication."
    if result.returncode == 126:
        return "The authentication dialog was dismissed." + (
            "\n\n" + text if text else ""
        )
    if result.returncode == 127:
        message = "pkexec could not run the command (exit 127)."
        if text:
            message += "\n\n" + text
        if "not authorized" in text.lower() or not text:
            message += (
                "\n\npolkit refused the request — check that a polkit "
                "authentication agent is running in your session."
            )
        return message
    return text or "Command failed with exit code %d." % result.returncode


def interface_stats(ifname, sysfs="/sys/class/net"):
    """RX/TX counters from sysfs — readable without root, no polkit prompt.

    Returns a dict with rx_bytes/tx_bytes/rx_packets/tx_packets, or None.
    """
    stats = {}
    try:
        for key in ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets"):
            with open(os.path.join(sysfs, ifname, "statistics", key)) as handle:
                stats[key] = int(handle.read().strip())
    except (OSError, ValueError):
        return None
    return stats


def human_bytes(n):
    value = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024 or unit == "TiB":
            return "%d B" % value if unit == "B" else "%.1f %s" % (value, unit)
        value /= 1024.0


def human_bytes_short(n):
    """Compact form for menu labels: 4.3M, 12K, 0B."""
    return human_bytes(n).replace("iB", "").replace(" ", "")