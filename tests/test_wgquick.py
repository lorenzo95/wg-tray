"""Tests for unprivileged sysfs counter reads and byte formatting."""

import os
import tempfile
import unittest

from wgtray import wgquick


class InterfaceStats(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.stats_dir = os.path.join(self.tmp.name, "wgtest", "statistics")
        os.makedirs(self.stats_dir)
        self.values = {"rx_bytes": 85440, "tx_bytes": 104857,
                       "rx_packets": 1204, "tx_packets": 980}
        for key, value in self.values.items():
            with open(os.path.join(self.stats_dir, key), "w") as f:
                f.write(str(value) + "\n")

    def test_reads_counters(self):
        self.assertEqual(wgquick.interface_stats("wgtest", sysfs=self.tmp.name),
                         self.values)

    def test_missing_interface(self):
        self.assertIsNone(wgquick.interface_stats("nope", sysfs=self.tmp.name))

    def test_corrupt_counter(self):
        with open(os.path.join(self.stats_dir, "rx_bytes"), "w") as f:
            f.write("garbage")
        self.assertIsNone(wgquick.interface_stats("wgtest", sysfs=self.tmp.name))


class HumanBytes(unittest.TestCase):
    def test_formatting(self):
        cases = [(0, "0 B"), (999, "999 B"), (1024, "1.0 KiB"),
                 (1536, "1.5 KiB"), (1048576, "1.0 MiB"),
                 (1073741824, "1.0 GiB"), (1099511627776, "1.0 TiB")]
        for value, expected in cases:
            self.assertEqual(wgquick.human_bytes(value), expected, value)

    def test_float_rate(self):
        self.assertEqual(wgquick.human_bytes(2048.0), "2.0 KiB")

    def test_short(self):
        self.assertEqual(wgquick.human_bytes_short(0), "0B")
        self.assertEqual(wgquick.human_bytes_short(1536), "1.5K")
        self.assertEqual(wgquick.human_bytes_short(4508876), "4.3M")


if __name__ == "__main__":
    unittest.main()