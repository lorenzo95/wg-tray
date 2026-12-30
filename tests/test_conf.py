"""Tests for conf parsing, validation, names and runtime rendering."""

import base64
import unittest

from wgtray import conf

KEY = base64.b64encode(bytes(range(32))).decode()
KEY2 = base64.b64encode(bytes(range(1, 33))).decode()

GOOD = (
    "[Interface]\n"
    "PrivateKey = %s\n"
    "Address = 10.0.0.2/32\n"
    "DNS = 1.1.1.1\n"
    "\n"
    "[Peer]\n"
    "PublicKey = %s\n"
    "AllowedIPs = 0.0.0.0/0, ::/0\n"
    "Endpoint = vpn.example.com:51820\n"
    "PersistentKeepalive = 25\n"
) % (KEY, KEY2)


class Names(unittest.TestCase):
    def test_valid(self):
        for name in ("wg0", "my-vpn_1", "a+b=c.d", "A" * 15, "warp"):
            self.assertTrue(conf.valid_name(name), name)

    def test_invalid(self):
        for name in ("", None, "A" * 16, "has space", "sla/sh", "ümlaut", "a:b"):
            self.assertFalse(conf.valid_name(name), name)
        with self.assertRaises(conf.ConfError):
            conf.check_name("bad name")


class Validate(unittest.TestCase):
    def test_good(self):
        self.assertTrue(conf.validate(GOOD))

    def test_template_valid(self):
        self.assertTrue(conf.validate(conf.template(KEY, KEY2)))

    def test_missing_interface(self):
        with self.assertRaises(conf.ConfError):
            conf.validate("[Peer]\nPublicKey = %s\n" % KEY2)

    def test_missing_peer(self):
        with self.assertRaises(conf.ConfError):
            conf.validate("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/32\n" % KEY)

    def test_bad_private_key(self):
        with self.assertRaises(conf.ConfError):
            conf.validate(GOOD.replace(KEY, "not-base64!!"))
        with self.assertRaises(conf.ConfError):
            conf.validate(GOOD.replace(KEY, base64.b64encode(b"short").decode()))

    def test_missing_address(self):
        with self.assertRaises(conf.ConfError):
            conf.validate(GOOD.replace("Address = 10.0.0.2/32\n", ""))

    def test_bad_address(self):
        with self.assertRaises(conf.ConfError):
            conf.validate(GOOD.replace("10.0.0.2/32", "10.0.0.2/33"))

    def test_bad_allowedips(self):
        with self.assertRaises(conf.ConfError):
            conf.validate(GOOD.replace("0.0.0.0/0, ::/0", "10.0.0.0/99"))

    def test_bad_endpoint(self):
        with self.assertRaises(conf.ConfError):
            conf.validate(GOOD.replace("vpn.example.com:51820", "vpn.example.com"))

    def test_unknown_key(self):
        with self.assertRaises(conf.ConfError):
            conf.validate(GOOD.replace("DNS = 1.1.1.1", "Bogus = 1"))

    def test_key_outside_section(self):
        with self.assertRaises(conf.ConfError):
            conf.validate("PrivateKey = %s\n" % KEY + GOOD)

    def test_helpers(self):
        self.assertEqual(conf.get_private_key(GOOD), KEY)
        self.assertEqual(conf.get_endpoints(GOOD), ["vpn.example.com:51820"])
        self.assertTrue(conf.has_dns(GOOD))
        self.assertFalse(conf.has_dns(GOOD.replace("DNS = 1.1.1.1\n", "")))
        self.assertEqual(conf.get_addresses(GOOD), ["10.0.0.2/32"])
        self.assertEqual(conf.get_dns(GOOD), ["1.1.1.1"])
        self.assertEqual(conf.get_dns(GOOD.replace("DNS = 1.1.1.1\n", "")), [])


class RenderRuntime(unittest.TestCase):
    def test_full_keeps_allowed(self):
        out = conf.render_runtime(GOOD, "full")
        self.assertIn("AllowedIPs = 0.0.0.0/0, ::/0", out)
        self.assertNotIn("PostUp", out)

    def test_split_rewrites_defaults(self):
        out = conf.render_runtime(GOOD, "split")
        self.assertIn("AllowedIPs = 0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1", out)
        self.assertNotIn("0.0.0.0/0", out)

    def test_split_keeps_specific_cidrs(self):
        text = GOOD.replace("0.0.0.0/0, ::/0", "0.0.0.0/0, 192.168.7.0/24")
        out = conf.render_runtime(text, "split")
        self.assertIn("192.168.7.0/24", out)
        self.assertIn("128.0.0.0/1", out)

    def test_post_commands_in_interface(self):
        out = conf.render_runtime(
            GOOD, "split",
            post_up=["ip route replace 1.2.3.4/32 via 192.168.1.1 dev eth0"],
            post_down=["ip route del 1.2.3.4/32 via 192.168.1.1 dev eth0 || true"],
        )
        lines = out.splitlines()
        peer_idx = lines.index("[Peer]")
        up_idx = next(i for i, l in enumerate(lines) if l.startswith("PostUp"))
        down_idx = next(i for i, l in enumerate(lines) if l.startswith("PostDown"))
        self.assertLess(up_idx, peer_idx)
        self.assertLess(down_idx, peer_idx)
        iface_idx = lines.index("[Interface]")
        self.assertLess(iface_idx, up_idx)
        self.assertLess(iface_idx, down_idx)

    def test_comments_preserved(self):
        text = GOOD.replace("DNS = 1.1.1.1", "# DNS = 1.1.1.1")
        out = conf.render_runtime(text, "split")
        self.assertIn("# DNS = 1.1.1.1", out)

    def test_peer_without_allowedips_gets_default(self):
        text = GOOD.replace("AllowedIPs = 0.0.0.0/0, ::/0\n", "")
        out = conf.render_runtime(text, "split")
        self.assertIn("AllowedIPs = 0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1", out)
        out_full = conf.render_runtime(text, "full")
        self.assertIn("AllowedIPs = 0.0.0.0/0, ::/0", out_full)

    def test_multiple_peers(self):
        text = GOOD + "\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\n" % KEY
        out = conf.render_runtime(text, "split")
        self.assertEqual(out.count("AllowedIPs = 0.0.0.0/1, 128.0.0.0/1"), 2)

    def test_strip_dns_comments_out(self):
        out = conf.render_runtime(GOOD, "full", strip_dns=True)
        self.assertIn("# DNS = 1.1.1.1", out)
        self.assertNotIn("\nDNS = ", out)
        self.assertTrue(conf.validate(out))

    def test_strip_dns_split_combined(self):
        out = conf.render_runtime(GOOD, "split", strip_dns=True)
        self.assertIn("# DNS = 1.1.1.1", out)
        self.assertIn("0.0.0.0/1, 128.0.0.0/1", out)

    def test_dns_kept_by_default(self):
        out = conf.render_runtime(GOOD, "full")
        self.assertIn("\nDNS = 1.1.1.1", out)

    def test_runtime_output_validates(self):
        out = conf.render_runtime(GOOD, "split", post_up=["true"], post_down=["true"])
        self.assertTrue(conf.validate(out))


if __name__ == "__main__":
    unittest.main()