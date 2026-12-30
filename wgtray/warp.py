"""Native Cloudflare WARP registration (baked-in wireguard-warp-generator).

Mirrors lanrat/wireguard-warp-generator (scripts/warp-register.sh):
POST the public key to the WARP registration API; the response carries the
assigned addresses, the peer public key and the endpoint. No Go binary, no
external dependencies beyond stdlib + `wg` for key generation.

Registering a device implies acceptance of the Cloudflare WARP Terms of
Service; the UI asks for explicit acknowledgement before calling this.
"""

import json
import logging
import urllib.error
import urllib.request
from datetime import datetime, timezone

from . import keys

log = logging.getLogger(__name__)

API_URL = "https://api.cloudflareclient.com/v0a737/reg"
WARP_DNS = "1.1.1.1, 1.0.0.1, 2606:4700:4700::1111, 2606:4700:4700::1001"
WARP_MTU = 1280


class WarpError(RuntimeError):
    pass


class Registration:
    def __init__(self, private_key, peer_public_key, endpoint, addresses):
        self.private_key = private_key
        self.peer_public_key = peer_public_key
        self.endpoint = endpoint
        self.addresses = addresses  # e.g. ["172.16.0.2/32", "2606:.../128"]


def register(device_name="", timeout=25):
    """Generate a keypair and register it with WARP. Returns Registration."""
    private_key, public_key = keys.generate_keypair()
    tos = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000+00:00")
    payload = {
        "key": public_key,
        "install_id": "",
        "warp_enabled": True,
        "tos": tos,
        "type": "Linux",
        "locale": "en_US",
    }
    if device_name:
        payload["name"] = device_name
    request = urllib.request.Request(
        API_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "User-Agent": "wg-tray/1.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read().decode("utf-8", "replace")[:300]
        except Exception:
            pass
        raise WarpError("WARP API returned HTTP %d. %s" % (exc.code, detail))
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise WarpError("Could not reach the WARP API: %s" % exc)

    try:
        config = body["config"]
        peer = config["peers"][0]
        peer_public_key = peer["public_key"]
        endpoint = peer["endpoint"]["host"]
        addrs = config["interface"]["addresses"]
        addresses = [addrs["v4"] + "/32"]
        if addrs.get("v6"):
            addresses.append(addrs["v6"] + "/128")
    except (KeyError, IndexError, TypeError) as exc:
        log.error("unexpected WARP response: %s", body)
        raise WarpError("Unexpected response from the WARP API (missing %s)." % exc)
    if not peer_public_key or not endpoint:
        raise WarpError("WARP API response is missing the peer key or endpoint.")
    return Registration(private_key, peer_public_key, endpoint, addresses)


def build_conf(registration):
    """Canonical WARP conf: full-tunnel AllowedIPs; the chosen full/split
    mode lives in settings and is applied at activation time."""
    return (
        "[Interface]\n"
        "PrivateKey = %s\n"
        "Address = %s\n"
        "DNS = %s\n"
        "MTU = %d\n"
        "\n"
        "[Peer]\n"
        "PublicKey = %s\n"
        "AllowedIPs = 0.0.0.0/0, ::/0\n"
        "Endpoint = %s\n"
        "PersistentKeepalive = 25\n"
    ) % (
        registration.private_key,
        ", ".join(registration.addresses),
        WARP_DNS,
        WARP_MTU,
        registration.peer_public_key,
        registration.endpoint,
    )