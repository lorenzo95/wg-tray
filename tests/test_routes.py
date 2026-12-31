"""Tests for full/split CIDR math, endpoint parsing and bypass commands."""

import json
import os
import tempfile
import unittest
from unittest import mock

from wgtray import routes


class TransformAllowed(unittest.TestCase):
    def test_split_v4(self):
        self.assertEqual(
            routes.transform_allowed(["0.0.0.0/0"], "split"),
            ["0.0.0.0/1", "128.0.0.0/1"],
        )

    def test_split_v6(self):
        self.assertEqual(
            routes.transform_allowed(["::/0"], "split"), ["::/1", "8000::/1"]
        )

    def test_split_both(self):
        self.assertEqual(
            routes.transform_allowed(["0.0.0.0/0", "::/0"], "split"),
            ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"],
        )

    def test_split_keeps_specifics(self):
        self.assertEqual(
            routes.transform_allowed(["10.0.0.0/8", "0.0.0.0/0"], "split"),
            ["10.0.0.0/8", "0.0.0.0/1", "128.0.0.0/1"],
        )

    def test_full_unchanged(self):
        cidrs = ["0.0.0.0/0", "::/0", "192.168.1.0/24"]
        self.assertEqual(routes.transform_allowed(cidrs, "full"), cidrs)

    def test_dedup(self):
        self.assertEqual(
            routes.transform_allowed(["0.0.0.0/0", "0.0.0.0/0"], "split"),
            ["0.0.0.0/1", "128.0.0.0/1"],
        )

    def test_invalid_passes_through(self):
        self.assertEqual(routes.transform_allowed(["garbage"], "split"), ["garbage"])

    def test_default_allowed(self):
        self.assertEqual(routes.default_allowed("full"), ["0.0.0.0/0", "::/0"])
        self.assertEqual(
            routes.default_allowed("split"),
            ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"],
        )


class ParseEndpoint(unittest.TestCase):
    def test_host_port(self):
        self.assertEqual(
            routes.parse_endpoint("vpn.example.com:51820"), ("vpn.example.com", 51820)
        )

    def test_ipv4(self):
        self.assertEqual(routes.parse_endpoint("203.0.113.7:2408"), ("203.0.113.7", 2408))

    def test_ipv6_brackets(self):
        self.assertEqual(
            routes.parse_endpoint("[2606:4700:d0::1]:2408"), ("2606:4700:d0::1", 2408)
        )

    def test_invalid(self):
        for ep in ("host", "host:", ":123", "host:abc", ""):
            self.assertIsNone(routes.parse_endpoint(ep), ep)


class BypassCommands(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        patches = [
            mock.patch.object(routes, "default_route_v4", return_value=("192.168.1.1", "eth0")),
            mock.patch.object(routes, "default_route_v6", return_value=("fe80::1", "eth0")),
            mock.patch.object(routes, "resolve_host_all", side_effect=lambda h: ["162.159.192.1"]),
            mock.patch.object(routes, "ENDPOINT_CACHE",
                              os.path.join(self.tmp.name, "endpoint-cache.json")),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def test_split_adds_endpoint_bypass(self):
        up, down, warnings = routes.bypass_commands(
            ["engage.cloudflareclient.com:2408"], [], "split"
        )
        self.assertEqual(warnings, [])
        self.assertEqual(up, ["ip route replace 162.159.192.1/32 via 192.168.1.1 dev eth0"])
        self.assertEqual(
            down,
            ["ip route del 162.159.192.1/32 via 192.168.1.1 dev eth0 2>/dev/null || true"],
        )

    def test_dual_stack_endpoint_bypasses_both(self):
        with mock.patch.object(
            routes, "resolve_host_all",
            return_value=["162.159.192.1", "2606:4700:d0::a29f:c001"],
        ):
            up, down, warnings = routes.bypass_commands(
                ["engage.cloudflareclient.com:2408"], [], "split"
            )
        self.assertEqual(warnings, [])
        self.assertIn("ip route replace 162.159.192.1/32 via 192.168.1.1 dev eth0", up)
        self.assertIn(
            "ip -6 route replace 2606:4700:d0::a29f:c001/128 via fe80::1 dev eth0", up
        )
        self.assertEqual(len(down), 2)

    def test_full_skips_endpoint_bypass(self):
        up, down, warnings = routes.bypass_commands(
            ["engage.cloudflareclient.com:2408"], [], "full"
        )
        self.assertEqual((up, down, warnings), ([], [], []))

    def test_extra_cidrs_both_modes(self):
        for mode in ("full", "split"):
            up, down, warnings = routes.bypass_commands([], ["203.0.113.7", "198.51.100.0/24"], mode)
            self.assertEqual(warnings, [])
            self.assertIn("ip route replace 203.0.113.7/32 via 192.168.1.1 dev eth0", up)
            self.assertIn("ip route replace 198.51.100.0/24 via 192.168.1.1 dev eth0", up)
            self.assertEqual(len(down), 2)

    def test_v6_bypass(self):
        up, down, warnings = routes.bypass_commands([], ["2001:db8::/32"], "split")
        self.assertEqual(warnings, [])
        self.assertEqual(up, ["ip -6 route replace 2001:db8::/32 via fe80::1 dev eth0"])

    def test_invalid_cidr_warns(self):
        up, down, warnings = routes.bypass_commands([], ["not-an-ip"], "split")
        self.assertEqual(up, [])
        self.assertEqual(len(warnings), 1)

    def test_no_gateway_warns(self):
        with mock.patch.object(routes, "default_route_v4", return_value=None):
            up, down, warnings = routes.bypass_commands([], ["203.0.113.7"], "split")
        self.assertEqual(up, [])
        self.assertEqual(len(warnings), 1)

    def test_unresolvable_endpoint_warns(self):
        with mock.patch.object(routes, "resolve_host_all", return_value=[]):
            up, down, warnings = routes.bypass_commands(["bad.host:2408"], [], "split")
        self.assertEqual(up, [])
        self.assertEqual(len(warnings), 1)


class EndpointCache(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        patcher = mock.patch.object(
            routes, "ENDPOINT_CACHE", os.path.join(self.tmp.name, "cache.json"))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_dns_success_populates_cache(self):
        with mock.patch.object(routes, "resolve_host_all", return_value=["1.2.3.4"]):
            ips, source = routes.resolve_endpoint_ips("host.example")
        self.assertEqual((ips, source), (["1.2.3.4"], "dns"))
        with open(routes.ENDPOINT_CACHE) as f:
            self.assertEqual(json.load(f)["host.example"], ["1.2.3.4"])

    def test_dns_failure_falls_back_to_cache(self):
        with open(routes.ENDPOINT_CACHE, "w") as f:
            json.dump({"host.example": ["5.6.7.8"]}, f)
        with mock.patch.object(routes, "resolve_host_all", return_value=[]):
            ips, source = routes.resolve_endpoint_ips("host.example")
        self.assertEqual((ips, source), (["5.6.7.8"], "cache"))

    def test_no_dns_no_cache(self):
        with mock.patch.object(routes, "resolve_host_all", return_value=[]):
            self.assertEqual(routes.resolve_endpoint_ips("x"), ([], "none"))


class SplitPreflight(unittest.TestCase):
    def test_ready(self):
        with mock.patch.object(routes, "resolve_endpoint_ips",
                               return_value=(["1.2.3.4"], "dns")), \
             mock.patch.object(routes, "default_route_v4", return_value=("gw", "eth0")), \
             mock.patch.object(routes, "default_route_v6", return_value=None):
            self.assertEqual(routes.split_preflight(["h:51820"]), [])

    def test_no_default_route(self):
        with mock.patch.object(routes, "resolve_endpoint_ips",
                               return_value=(["1.2.3.4"], "cache")), \
             mock.patch.object(routes, "default_route_v4", return_value=None), \
             mock.patch.object(routes, "default_route_v6", return_value=None):
            problems = routes.split_preflight(["h:51820"])
        self.assertEqual(len(problems), 1)
        self.assertIn("No IPv4 default route", problems[0])

    def test_unresolved_no_cache(self):
        with mock.patch.object(routes, "resolve_endpoint_ips",
                               return_value=([], "none")), \
             mock.patch.object(routes, "default_route_v4", return_value=("gw", "eth0")), \
             mock.patch.object(routes, "default_route_v6", return_value=None):
            problems = routes.split_preflight(["h:51820"])
        self.assertIn("Cannot resolve endpoint", problems[0])


if __name__ == "__main__":
    unittest.main()