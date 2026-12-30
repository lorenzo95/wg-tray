"""Parsing, validation and runtime rendering of wg-quick .conf files.

The canonical user config is never modified by mode switching; instead a
runtime copy is rendered with transformed AllowedIPs and PostUp/PostDown
bypass routes (see routes.py and wgquick.py).
"""

import base64
import binascii
import ipaddress
import re

NAME_RE = re.compile(r"^[a-zA-Z0-9_=+.-]{1,15}$")
ENDPOINT_RE = re.compile(r"^(\[[0-9a-fA-F:]+\]|[A-Za-z0-9._-]+):([0-9]{1,5})$")

# Keys accepted by wg-quick / wg setconf (lowercase).
IFACE_KEYS = {
    "privatekey", "listenport", "fwmark", "address", "dns", "mtu", "table",
    "preup", "postup", "predown", "postdown",
}
PEER_KEYS = {
    "publickey", "presharedkey", "allowedips", "endpoint", "persistentkeepalive",
}


class ConfError(ValueError):
    """Raised for invalid tunnel names or config content."""


def valid_name(name):
    return bool(NAME_RE.match(name or ""))


def check_name(name):
    if not valid_name(name):
        raise ConfError(
            "Invalid tunnel name %r: use 1-15 characters from A-Z a-z 0-9 _ = + . -"
            % (name,)
        )


def _check_key(value, what):
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise ConfError("%s is not valid base64" % what)
    if len(raw) != 32:
        raise ConfError("%s must decode to 32 bytes (got %d)" % (what, len(raw)))


def parse_sections(text):
    """Return [(section_name_lower, [(key_lower, value), ...]), ...].

    Comments and blank lines are ignored. Raises ConfError on structural
    problems (key outside a section, unknown section, missing '=').
    """
    sections = []
    current = None
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            name = line[1:-1].strip().lower()
            if name not in ("interface", "peer"):
                raise ConfError("Line %d: unknown section [%s]" % (lineno, line[1:-1]))
            current = (name, [])
            sections.append(current)
            continue
        if current is None:
            raise ConfError("Line %d: key/value outside of a section" % lineno)
        key, sep, value = line.partition("=")
        if not sep:
            raise ConfError("Line %d: expected Key = Value" % lineno)
        current[1].append((key.strip().lower(), value.strip()))
    return sections


def _values(entries, key):
    return [v for k, v in entries if k == key]


def _split_list(value):
    return [part.strip() for part in value.split(",") if part.strip()]


def validate(text):
    """Validate a wg-quick config; raise ConfError with a helpful message."""
    from .routes import parse_endpoint  # local import avoids a cycle

    sections = parse_sections(text)
    if not sections or sections[0][0] != "interface":
        raise ConfError("Config must start with an [Interface] section")
    iface = sections[0][1]
    peers = [entries for name, entries in sections[1:] if name == "peer"]
    if not peers:
        raise ConfError("Config needs at least one [Peer] section")

    for key, _ in iface:
        if key not in IFACE_KEYS:
            raise ConfError("Unknown [Interface] key: %s" % key)

    priv = _values(iface, "privatekey")
    if len(priv) != 1:
        raise ConfError("[Interface] needs exactly one PrivateKey")
    _check_key(priv[0], "PrivateKey")

    addresses = [a for v in _values(iface, "address") for a in _split_list(v)]
    if not addresses:
        raise ConfError("[Interface] needs at least one Address (e.g. 10.0.0.2/32)")
    for addr in addresses:
        try:
            ipaddress.ip_interface(addr)
        except ValueError:
            raise ConfError("Invalid Address: %s" % addr)

    for dns in [d for v in _values(iface, "dns") for d in _split_list(v)]:
        try:
            ipaddress.ip_address(dns)
        except ValueError:
            raise ConfError("Invalid DNS server: %s" % dns)

    for key in ("mtu", "listenport"):
        for val in _values(iface, key):
            if not val.isdigit():
                raise ConfError("%s must be a number" % key)
            if key == "listenport" and int(val) > 65535:
                raise ConfError("ListenPort out of range")

    for i, peer in enumerate(peers, 1):
        for key, _ in peer:
            if key not in PEER_KEYS:
                raise ConfError("Unknown [Peer] key: %s" % key)
        pub = _values(peer, "publickey")
        if len(pub) != 1:
            raise ConfError("[Peer] #%d needs exactly one PublicKey" % i)
        _check_key(pub[0], "PublicKey")
        for psk in _values(peer, "presharedkey"):
            _check_key(psk, "PresharedKey")
        for val in _values(peer, "allowedips"):
            for cidr in _split_list(val):
                try:
                    ipaddress.ip_network(cidr, strict=False)
                except ValueError:
                    raise ConfError("Invalid AllowedIPs entry: %s" % cidr)
        for ep in _values(peer, "endpoint"):
            if parse_endpoint(ep) is None:
                raise ConfError("Invalid Endpoint (want host:port): %s" % ep)
        for ka in _values(peer, "persistentkeepalive"):
            if not ka.isdigit():
                raise ConfError("PersistentKeepalive must be a number")
    return True


def get_private_key(text):
    for name, entries in parse_sections(text):
        if name == "interface":
            vals = _values(entries, "privatekey")
            if vals:
                return vals[0]
    return None


def get_endpoints(text):
    """All peer Endpoint values (host:port strings)."""
    out = []
    for name, entries in parse_sections(text):
        if name == "peer":
            out.extend(_values(entries, "endpoint"))
    return out


def has_dns(text):
    for name, entries in parse_sections(text):
        if name == "interface" and _values(entries, "dns"):
            return True
    return False


def get_addresses(text):
    for name, entries in parse_sections(text):
        if name == "interface":
            return [a for v in _values(entries, "address") for a in _split_list(v)]
    return []


def get_dns(text):
    for name, entries in parse_sections(text):
        if name == "interface":
            return [d for v in _values(entries, "dns") for d in _split_list(v)]
    return []


def render_runtime(text, mode="full", post_up=(), post_down=(), strip_dns=False):
    """Render the activation-time copy of a config.

    * split mode: every 0.0.0.0/0 becomes 0.0.0.0/1 + 128.0.0.0/1 and every
      ::/0 becomes ::/1 + 8000::/1; more-specific CIDRs pass through untouched.
    * full mode: AllowedIPs are kept exactly as written.
    * PostUp/PostDown commands are appended to the [Interface] section.
    * Peers without AllowedIPs get the mode default.
    * strip_dns: DNS= lines in [Interface] are commented out so the system
      keeps its current (local) resolvers.
    Comments and ordering are preserved.
    """
    from .routes import transform_allowed, default_allowed

    out = []
    section = None
    peer_blocks = []  # [start_index_in_out, end_index_or_None, has_allowed]
    iface_insert = None

    for raw in text.splitlines():
        stripped = raw.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            if peer_blocks and peer_blocks[-1][1] is None:
                peer_blocks[-1][1] = len(out)
            section = stripped[1:-1].strip().lower()
            if section == "peer":
                peer_blocks.append([len(out), None, False])
            if section != "interface" and iface_insert is None:
                iface_insert = len(out)
            out.append(raw)
            continue
        key, sep, value = stripped.partition("=")
        if sep and strip_dns and section == "interface" and key.strip().lower() == "dns":
            out.append("# " + raw)
            continue
        if sep and section == "peer" and key.strip().lower() == "allowedips":
            cidrs = _split_list(value)
            out.append("AllowedIPs = " + ", ".join(transform_allowed(cidrs, mode)))
            if peer_blocks:
                peer_blocks[-1][2] = True
            continue
        out.append(raw)

    if peer_blocks and peer_blocks[-1][1] is None:
        peer_blocks[-1][1] = len(out)
    if iface_insert is None:
        iface_insert = len(out)

    # Insert missing AllowedIPs (reverse order keeps earlier indices valid).
    for _start, end, has in reversed(peer_blocks):
        if not has:
            out.insert(end, "AllowedIPs = " + ", ".join(default_allowed(mode)))

    extra = ["PostUp = %s" % c for c in post_up]
    extra += ["PostDown = %s" % c for c in post_down]
    for i, cmd in enumerate(extra):
        out.insert(iface_insert + i, cmd)
    return "\n".join(out) + "\n"


def template(private_key, public_key):
    """Windows-app style starting point for a new tunnel."""
    return (
        "[Interface]\n"
        "PrivateKey = %s\n"
        "Address = 10.0.0.2/32\n"
        "# DNS = 1.1.1.1\n"
        "\n"
        "[Peer]\n"
        "PublicKey = %s\n"
        "AllowedIPs = 0.0.0.0/0, ::/0\n"
        "Endpoint = vpn.example.com:51820\n"
        "PersistentKeepalive = 25\n"
    ) % (private_key, public_key)