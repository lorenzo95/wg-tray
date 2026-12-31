"""Tests for kill-switch ruleset generation and bypass derivation."""

import os
import tempfile
import unittest
from unittest import mock

from wgtray import killswitch


class Ruleset(unittest.TestCase):
    def test_both_families_and_policy(self):
        rs = killswitch.build_ruleset(
            ["wg0"], ["192.168.1.0/24", "1.2.3.4/32"], ["fd00::/64", "2001:db8::1/128"]
        )
        self.assertIn("destroy table inet wg_tray_ks", rs)
        self.assertIn("table inet wg_tray_ks {", rs)
        self.assertIn("type filter hook output priority 0; policy drop;", rs)
        self.assertIn("ip daddr @bypass4 accept", rs)
        self.assertIn("ip6 daddr @bypass6 accept", rs)
        self.assertIn("192.168.1.0/24", rs)
        self.assertIn("fd00::/64", rs)
        self.assertIn('oifname @ks_ifaces accept', rs)
        self.assertIn('"wg0"', rs)

    def test_v6_control_plane_allowed(self):
        rs = killswitch.build_ruleset(["wg0"], [], [])
        # NDP/RA/PMTUD must survive or v6 LAN breaks
        self.assertIn("meta l4proto icmpv6 accept", rs)
        # DHCP v4 + v6
        self.assertIn("udp dport { 67, 68, 546, 547 } accept", rs)
        # PMTUD for v4
        self.assertIn("destination-unreachable", rs)

    def test_empty_sets_valid(self):
        rs = killswitch.build_ruleset([], [], [])
        self.assertNotIn("elements", rs)
        self.assertIn("policy drop;", rs)

    def test_apply_snippet(self):
        snippet, stdin = killswitch.apply_snippet("table inet x {}\n")
        self.assertEqual(snippet, "nft -f -")
        self.assertEqual(stdin, "table inet x {}\n")
        snippet, stdin = killswitch.apply_snippet(None)
        self.assertEqual(snippet, "nft destroy table inet wg_tray_ks")
        self.assertIsNone(stdin)


class ConnectedSubnets(unittest.TestCase):
    def test_derivation(self):
        def fake_ip_json(*args):
            if args[0] == "-4":
                return [
                    {"ifname": "lo", "addr_info": [{"local": "127.0.0.1", "prefixlen": 8}]},
                    {"ifname": "eth0", "addr_info": [
                        {"local": "192.168.1.3", "prefixlen": 24},
                        {"local": "169.254.5.5", "prefixlen": 16},  # link-local: skip
                    ]},
                    {"ifname": "wg0", "addr_info": [{"local": "172.16.0.2", "prefixlen": 32}]},
                ]
            return [
                {"ifname": "eth0", "addr_info": [
                    {"local": "fd68:a4d3:aaf6:20::3", "prefixlen": 64},
                    {"local": "fe80::1", "prefixlen": 64},  # link-local: skip
                ]},
            ]
        with mock.patch.object(killswitch, "_ip_json", side_effect=fake_ip_json):
            v4, v6 = killswitch.connected_subnets()
        self.assertEqual(v4, ["172.16.0.2/32", "192.168.1.0/24"])
        self.assertEqual(v6, ["fd68:a4d3:aaf6:20::/64"])


class SystemDns(unittest.TestCase):
    def test_parse(self):
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as f:
            f.write("# comment\nsearch lan\nnameserver 192.168.1.2\n"
                    "nameserver 2606:4700:4700::1111\n")
            path = f.name
        try:
            self.assertEqual(killswitch.system_dns(path),
                             ["192.168.1.2", "2606:4700:4700::1111"])
        finally:
            os.unlink(path)


class BypassSets(unittest.TestCase):
    def test_dns_via_tunnel_not_bypassed(self):
        store = mock.Mock()
        store.read.side_effect = OSError("no conf")
        settings = mock.Mock()
        settings.tunnel.return_value = {"bypass": ["203.0.113.7"]}
        with mock.patch.object(killswitch, "connected_subnets",
                               return_value=(["192.168.1.0/24"], [])), \
             mock.patch.object(killswitch, "system_dns",
                               return_value=["1.1.1.1", "192.168.1.2"]), \
             mock.patch.object(killswitch, "_dev_for",
                               side_effect=lambda ip: "wg0" if ip == "1.1.1.1" else "eth0"):
            v4, v6 = killswitch.bypass_sets(store, settings, {"wg0"}, {"wg0"})
        self.assertIn("203.0.113.7/32", v4)      # user bypass
        self.assertIn("192.168.1.0/24", v4)      # LAN DNS covered by LAN subnet
        self.assertNotIn("1.1.1.1/32", v4)       # tunnel DNS: goes via wg0


    def test_overlapping_cidrs_minimized(self):
        self.assertEqual(
            killswitch._minimize(["192.168.1.0/24", "192.168.1.2/32", "10.0.0.0/8"]),
            ["10.0.0.0/8", "192.168.1.0/24"],
        )
        self.assertEqual(
            killswitch._minimize(["fd00::/64", "fd00::1/128"]), ["fd00::/64"]
        )

if __name__ == "__main__":
    unittest.main()