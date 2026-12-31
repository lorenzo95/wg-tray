"""Kill switch: one atomic nftables inet ruleset for IPv4 + IPv6.

Blocks all OUTPUT traffic that does not go through a kill-switch tunnel
(or an explicit bypass). Installed only after a successful tunnel up and
removed only after a successful down, so an unexpected tunnel drop leaves
the rules in place: fail-closed.

The inet family covers both address families in a single table, avoiding
the classic v4/v6 asymmetry bugs of paired iptables/ip6tables scripts.
"""

import ipaddress
import json
import logging
import os
import shutil
import subprocess

from . import conf, config, routes

log = logging.getLogger(__name__)

TABLE = "inet wg_tray_ks"
STATE_PATH = os.path.join(config.CACHE_DIR, "ks-state.json")


def available():
    if shutil.which("nft"):
        return True
    return any(os.path.isfile(p) and os.access(p, os.X_OK)
               for p in ("/usr/sbin/nft", "/sbin/nft"))


def _ip_json(*args):
    try:
        res = subprocess.run(
            ["ip", "-j"] + list(args), capture_output=True, text=True, timeout=10
        )
        if res.returncode != 0:
            return []
        return json.loads(res.stdout or "[]")
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return []


def connected_subnets():
    """Connected (LAN) subnets, both families, excluding link-local.

    Link-local is covered by the ICMPv6/DHCP allows instead, so NDP and
    DHCP keep working without opening a whole family's worth of space.
    """
    v4, v6 = [], []
    for flag, bucket in (("-4", v4), ("-6", v6)):
        for link in _ip_json(flag, "addr", "show"):
            if link.get("ifname") == "lo":
                continue
            for info in link.get("addr_info", []):
                local, prefix = info.get("local"), info.get("prefixlen")
                if local is None or prefix is None:
                    continue
                try:
                    net = ipaddress.ip_network("%s/%s" % (local, prefix), strict=False)
                except ValueError:
                    continue
                if net.is_link_local:
                    continue
                bucket.append(str(net))
    return sorted(set(v4)), sorted(set(v6))


def system_dns(resolv_conf="/etc/resolv.conf"):
    servers = []
    try:
        with open(resolv_conf, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    servers.append(parts[1])
    except OSError:
        pass
    return servers


def _dev_for(ip):
    try:
        res = subprocess.run(
            ["ip", "route", "get", ip], capture_output=True, text=True, timeout=5
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    tokens = res.stdout.split()
    if "dev" in tokens:
        return tokens[tokens.index("dev") + 1]
    return None


def _minimize(cidrs):
    """Drop CIDRs contained in a broader one: nft interval sets reject
    overlapping elements (e.g. a /32 DNS server inside the LAN /24)."""
    nets = [ipaddress.ip_network(c, strict=False) for c in cidrs]
    out = []
    for net in nets:
        if any(other != net and net.subnet_of(other) for other in nets):
            continue
        out.append(str(net))
    return sorted(set(out))


def _add(cidr, v4, v6):
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return
    (v4 if net.version == 4 else v6).add(str(net))


def bypass_sets(store, settings, engaged, intended_active):
    """Allowed destinations outside the tunnel, per family.

    engaged: KS-enabled tunnels that are (or will be) up.
    intended_active: interfaces expected up after the current action — used
    to decide whether system DNS goes via the tunnel (then it needs no bypass).
    """
    v4, v6 = set(), set()
    lan4, lan6 = connected_subnets()
    v4.update(lan4)
    v6.update(lan6)
    for server in system_dns():
        if _dev_for(server) not in intended_active:
            _add(server, v4, v6)
    for name in sorted(engaged):
        entry = settings.tunnel(name)
        for cidr in entry["bypass"]:
            _add(cidr, v4, v6)
        try:
            text = store.read(name)
        except (OSError, conf.ConfError):
            continue
        for endpoint in conf.get_endpoints(text):
            parsed = routes.parse_endpoint(endpoint)
            if not parsed:
                continue
            for ip in routes.resolve_host_all(parsed[0]):
                _add(ip + ("/32" if ":" not in ip else "/128"), v4, v6)
    return _minimize(v4), _minimize(v6)


def _set_block(name, kind, elements):
    lines = ["    set %s {" % name, "        type %s;" % kind, "        flags interval;"]
    if elements:
        lines.append("        elements = { %s }" % ", ".join(elements))
    lines.append("    }")
    return "\n".join(lines)


def build_ruleset(ifaces, v4, v6):
    """Atomic destroy+create of the kill-switch table (nft -f -)."""
    parts = [
        "destroy table %s" % TABLE,
        "table %s {" % TABLE,
        _set_block("bypass4", "ipv4_addr", v4),
        _set_block("bypass6", "ipv6_addr", v6),
        _set_block("ks_ifaces", "ifname", ['"%s"' % i for i in ifaces]),
        "    chain output {",
        "        type filter hook output priority 0; policy drop;",
        '        oifname "lo" accept',
        "        ct state established,related accept",
        "        oifname @ks_ifaces accept",
        "        ip daddr @bypass4 accept",
        "        ip6 daddr @bypass6 accept",
        "        udp dport { 67, 68, 546, 547 } accept",
        "        udp sport { 67, 68, 546, 547 } accept",
        "        meta l4proto icmpv6 accept",
        "        icmp type { destination-unreachable, time-exceeded, parameter-problem } accept",
        '        counter comment "wg-tray kill switch: blocked"',
        "    }",
        "}",
    ]
    return "\n".join(parts) + "\n"


def apply_snippet(ruleset):
    """Shell snippet applying (or removing) the ruleset; stdin carries it."""
    if ruleset is None:
        return "nft destroy table %s" % TABLE, None
    return "nft -f -", ruleset


def read_state():
    try:
        with open(STATE_PATH, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return [n for n in data.get("engaged", []) if isinstance(n, str)]
    except (OSError, ValueError):
        return []


def write_state(engaged):
    try:
        os.makedirs(os.path.dirname(STATE_PATH), mode=0o700, exist_ok=True)
        with open(STATE_PATH, "w", encoding="utf-8") as handle:
            json.dump({"engaged": sorted(engaged)}, handle)
    except OSError as exc:
        log.warning("could not write kill-switch state: %s", exc)