"""Full/split tunnel routing logic.

Split trick: replace 0.0.0.0/0 with 0.0.0.0/1 + 128.0.0.0/1 (and ::/0 with
::/1 + 8000::/1). The two /1 routes cover the whole address space but are
more specific than the default route, so the real default route is left in
place: connected LAN routes keep winning and wg-quick does not install its
fwmark policy rule. Existing sessions (RDP, SSH) are not hijacked.

Caveat handled here: without the fwmark, the tunnel's own UDP packets to the
endpoint would follow the /1 routes into the tunnel (loop). In split mode we
therefore add an explicit host route for the endpoint via the original
default gateway (PostUp), removed on PostDown.
"""

from . import config
import ipaddress
import json
import logging
import re
import socket
import subprocess
import os

log = logging.getLogger(__name__)

SPLIT_V4 = ["0.0.0.0/1", "128.0.0.0/1"]
SPLIT_V6 = ["::/1", "8000::/1"]
FULL_V4 = ["0.0.0.0/0"]
FULL_V6 = ["::/0"]

_ENDPOINT_RE = re.compile(r"^(\[[0-9a-fA-F:]+\]|[A-Za-z0-9._-]+):([0-9]{1,5})$")


def default_allowed(mode):
    if mode == "split":
        return SPLIT_V4 + SPLIT_V6
    return FULL_V4 + FULL_V6


def transform_allowed(cidrs, mode):
    """Apply the mode to a list of AllowedIPs CIDR strings.

    split: /0 networks become the /1 pair; everything else passes through.
    full:  unchanged. Order preserved, duplicates removed.
    """
    out = []
    for cidr in cidrs:
        if mode == "split":
            try:
                net = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                out.append(cidr)
                continue
            if net.prefixlen == 0:
                out.extend(SPLIT_V4 if net.version == 4 else SPLIT_V6)
                continue
        out.append(cidr)
    seen = set()
    deduped = []
    for cidr in out:
        if cidr not in seen:
            seen.add(cidr)
            deduped.append(cidr)
    return deduped


def parse_endpoint(endpoint):
    """'host:port' or '[v6]:port' -> (host, port) or None."""
    match = _ENDPOINT_RE.match(endpoint.strip())
    if not match:
        return None
    host = match.group(1)
    if host.startswith("["):
        host = host[1:-1]
    return host, int(match.group(2))


def resolve_host_all(host):
    """All numeric IPs for host (IPv4 and IPv6), [] on failure.

    wg may pick either family for the endpoint, so split-mode bypasses
    must cover every resolved address, not just the preferred one.
    """
    try:
        ipaddress.ip_address(host)
        return [host]  # already numeric
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_UDP)
    except socket.gaierror:
        return []
    seen, out = set(), []
    for info in infos:
        ip = info[4][0]
        if ip not in seen:
            seen.add(ip)
            out.append(ip)
    return out


def resolve_host(host):
    """Resolve to a single numeric IP, preferring IPv4. None on failure."""
    ips = resolve_host_all(host)
    for ip in ips:
        if ":" not in ip:
            return ip
    return ips[0] if ips else None

ENDPOINT_CACHE = os.path.join(config.CACHE_DIR, "endpoint-cache.json")


def _load_endpoint_cache():
    try:
        with open(ENDPOINT_CACHE, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_endpoint_cache(cache):
    try:
        os.makedirs(os.path.dirname(ENDPOINT_CACHE), mode=0o700, exist_ok=True)
        with open(ENDPOINT_CACHE, "w", encoding="utf-8") as handle:
            json.dump(cache, handle)
    except OSError as exc:
        log.warning("could not write endpoint cache: %s", exc)


def resolve_endpoint_ips(host):
    """(ips, source): live DNS first, persistent cache as fallback.

    At boot (WiFi/DHCP/DNS not up yet) the cache keeps split-tunnel
    endpoint bypasses buildable; WARP/anycast endpoint IPs are stable.
    """
    ips = resolve_host_all(host)
    if ips:
        cache = _load_endpoint_cache()
        if cache.get(host) != ips:
            cache[host] = ips
            _save_endpoint_cache(cache)
        return ips, "dns"
    cached = _load_endpoint_cache().get(host) or []
    return cached, ("cache" if cached else "none")


def split_preflight(endpoints):
    """Problems that would make a split tunnel loop or blackhole.

    Checked BEFORE wg-quick up so a not-ready network aborts activation
    instead of leaving a looping tunnel behind.
    """
    problems = []
    gateways = {4: default_route_v4(), 6: default_route_v6()}
    for endpoint in endpoints:
        parsed = parse_endpoint(endpoint)
        if not parsed:
            problems.append("Cannot parse endpoint %r" % endpoint)
            continue
        ips, _source = resolve_endpoint_ips(parsed[0])
        if not ips:
            problems.append(
                "Cannot resolve endpoint %s and no cached IP exists" % parsed[0]
            )
            continue
        for ip in ips:
            family = 6 if ":" in ip else 4
            if gateways[family] is None:
                problems.append("No IPv%d default route (network not up?)" % family)
    return list(dict.fromkeys(problems))


def _default_route(family):
    """(gateway, dev) of the current default route, or None. Unprivileged."""
    flag = "-4" if family == 4 else "-6"
    try:
        res = subprocess.run(
            ["ip", "-j", flag, "route", "show", "default"],
            capture_output=True, text=True, timeout=10,
        )
        if res.returncode != 0:
            return None
        routes = json.loads(res.stdout or "[]")
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return None
    for route in routes:
        if route.get("gateway") and route.get("dev"):
            return route["gateway"], route["dev"]
        for nexthop in route.get("nexthops", []):
            if nexthop.get("gateway") and nexthop.get("dev"):
                return nexthop["gateway"], nexthop["dev"]
    return None


def default_route_v4():
    return _default_route(4)


def default_route_v6():
    return _default_route(6)


def _route_cmd(action, cidr, gateway, dev):
    net = ipaddress.ip_network(cidr, strict=False)
    tool = "ip" if net.version == 4 else "ip -6"
    return "%s route %s %s via %s dev %s" % (tool, action, net, gateway, dev)


def bypass_commands(endpoints, extra_cidrs, mode):
    """Build (post_up, post_down, warnings) for activation.

    * endpoints: peer Endpoint strings; a /32 (or /128) bypass route via the
      original gateway is added in split mode only (full mode is covered by
      wg-quick's fwmark).
    * extra_cidrs: user bypass list, applied in both modes (main-table
      specifics win over wg-quick's suppress_prefixlength rule in full mode,
      and over the /1 routes in split mode).
    * 'replace' on up makes re-activation idempotent; 'del ... || true' on
      down keeps teardown robust if a route already vanished.
    """
    up, down, warnings = [], [], []
    gateways = {4: default_route_v4(), 6: default_route_v6()}

    targets = []
    if mode == "split":
        for endpoint in endpoints:
            parsed = parse_endpoint(endpoint)
            if not parsed:
                warnings.append("Could not parse endpoint %r" % endpoint)
                continue
            ips, source = resolve_endpoint_ips(parsed[0])
            if not ips:
                warnings.append(
                    "Could not resolve endpoint %s; split tunnel may loop "
                    "without a bypass route." % parsed[0]
                )
                continue
            if source == "cache":
                warnings.append(
                    "DNS unavailable; using cached endpoint IP for %s." % parsed[0]
                )
            for ip in ips:
                targets.append(ip + ("/32" if ":" not in ip else "/128"))
    targets.extend(extra_cidrs)
    seen = set()
    targets = [c for c in targets if not (c in seen or seen.add(c))]

    for cidr in targets:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            warnings.append("Invalid bypass CIDR skipped: %s" % cidr)
            continue
        gw = gateways[net.version]
        if gw is None:
            warnings.append(
                "No IPv%d default route; bypass for %s skipped." % (net.version, cidr)
            )
            continue
        gateway, dev = gw
        up.append(_route_cmd("replace", str(net), gateway, dev))
        down.append(_route_cmd("del", str(net), gateway, dev) + " 2>/dev/null || true")
    return up, down, warnings