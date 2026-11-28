"""Unit tests for parsing and port selection. No network traffic is sent.

Run:  py -m unittest -v
"""

import threading
import unittest
from unittest import mock

from ip_scanner import (MAX_PORTS, MAX_TARGETS, ip_key, parse_ports,
                        parse_targets, scan_host)


class ParsePortsTests(unittest.TestCase):
    def test_list_and_range(self):
        self.assertEqual(parse_ports("22, 80, 8000-8002"),
                         [22, 80, 8000, 8001, 8002])

    def test_duplicates_are_removed_and_sorted(self):
        self.assertEqual(parse_ports("80,22,80,21-22"), [21, 22, 80])

    def test_reversed_range_is_swapped(self):
        self.assertEqual(parse_ports("83-81"), [81, 82, 83])

    def test_boundaries(self):
        self.assertEqual(parse_ports("1,65535"), [1, 65535])

    def test_limit(self):
        self.assertEqual(len(parse_ports(f"1-{MAX_PORTS}")), MAX_PORTS)
        with self.assertRaisesRegex(ValueError, "Too many"):
            parse_ports(f"1-{MAX_PORTS + 1}")

    def test_invalid_inputs_raise_value_error(self):
        for text in ["", "  ", "http", "0", "65536", "80,", "-80", "80-",
                     "1-2-3", "8.0", "\\u00b2"]:
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    parse_ports(text)


@mock.patch("ip_scanner.get_hostname", return_value="")
class ScanHostTests(unittest.TestCase):
    def test_only_selected_ports_are_checked(self, _hostname):
        with mock.patch("ip_scanner.ping", return_value=1.0), \
             mock.patch("ip_scanner.check_port",
                        side_effect=lambda ip, p, *a: p == 8080) as check:
            result = scan_host("10.0.0.1", [22, 8080], threading.Event())
        self.assertEqual(result["ports"], [8080])
        self.assertEqual([c.args[1] for c in check.call_args_list],
                         [22, 8080])

    def test_no_ports_means_ping_only(self, _hostname):
        with mock.patch("ip_scanner.ping", return_value=None), \
             mock.patch("ip_scanner.check_port") as check:
            self.assertIsNone(scan_host("10.0.0.1", [], threading.Event()))
        check.assert_not_called()

    def test_custom_port_finds_host_that_blocks_ping(self, _hostname):
        with mock.patch("ip_scanner.ping", return_value=None), \
             mock.patch("ip_scanner.check_port",
                        side_effect=lambda ip, p, *a: p == 9000):
            result = scan_host("10.0.0.1", [9000], threading.Event())
        self.assertEqual(result["ports"], [9000])

    def test_stop_interrupts_port_loop(self, _hostname):
        stop = threading.Event()
        with mock.patch("ip_scanner.ping", return_value=1.0), \
             mock.patch("ip_scanner.check_port",
                        side_effect=lambda *a: stop.set()) as check:
            scan_host("10.0.0.1", [1, 2, 3], stop)
        self.assertEqual(check.call_count, 1)


class SingleAddressTests(unittest.TestCase):
    def test_single_ip(self):
        self.assertEqual(parse_targets("10.0.0.5"), ["10.0.0.5"])

    def test_surrounding_spaces_are_ignored(self):
        self.assertEqual(parse_targets("  10.0.0.5 \n"), ["10.0.0.5"])


class CidrTests(unittest.TestCase):
    def test_slash_24_skips_network_and_broadcast(self):
        hosts = parse_targets("192.168.1.0/24")
        self.assertEqual(len(hosts), 254)
        self.assertEqual(hosts[0], "192.168.1.1")
        self.assertEqual(hosts[-1], "192.168.1.254")

    def test_host_bits_are_allowed(self):
        self.assertEqual(parse_targets("192.168.1.77/30"),
                         ["192.168.1.77", "192.168.1.78"])

    def test_slash_31_keeps_both_addresses(self):
        self.assertEqual(parse_targets("10.0.0.0/31"),
                         ["10.0.0.0", "10.0.0.1"])

    def test_slash_32_is_one_address(self):
        self.assertEqual(parse_targets("10.0.0.5/32"), ["10.0.0.5"])


class RangeTests(unittest.TestCase):
    def test_full_range_includes_both_ends(self):
        self.assertEqual(parse_targets("192.168.1.10-192.168.1.12"),
                         ["192.168.1.10", "192.168.1.11", "192.168.1.12"])

    def test_short_range(self):
        self.assertEqual(parse_targets("192.168.1.10-12"),
                         ["192.168.1.10", "192.168.1.11", "192.168.1.12"])

    def test_spaces_around_dash(self):
        self.assertEqual(parse_targets("192.168.1.10 - 11"),
                         ["192.168.1.10", "192.168.1.11"])

    def test_reversed_range_is_swapped(self):
        self.assertEqual(parse_targets("192.168.1.12-10"),
                         ["192.168.1.10", "192.168.1.11", "192.168.1.12"])

    def test_range_crosses_subnet_boundary(self):
        self.assertEqual(parse_targets("10.0.0.255-10.0.1.1"),
                         ["10.0.0.255", "10.0.1.0", "10.0.1.1"])

    def test_one_address_range(self):
        self.assertEqual(parse_targets("10.0.0.5-5"), ["10.0.0.5"])


class InvalidInputTests(unittest.TestCase):
    def test_invalid_inputs_raise_value_error(self):
        # The GUI relies on ValueError to show "Invalid target".
        bad_inputs = [
            "",
            "hello",
            "192.168.1",
            "192.168.1.256",
            "192.168.1.0/33",
            "192.168.1.10-300",
            "192.168.1.10-",
            "-192.168.1.10",
            "10.0.0.1-5-9",
        ]
        for text in bad_inputs:
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    parse_targets(text)


class LimitTests(unittest.TestCase):
    def test_slash_16_is_allowed(self):
        self.assertEqual(len(parse_targets("10.0.0.0/16")), MAX_TARGETS - 2)

    def test_range_at_limit_is_allowed(self):
        hosts = parse_targets("10.0.0.0-10.0.255.255")
        self.assertEqual(len(hosts), MAX_TARGETS)

    def test_oversized_targets_are_rejected(self):
        for text in ["10.0.0.0-10.1.0.0",
                     "10.0.0.0/15",
                     "10.0.0.0/8",
                     "0.0.0.0/0",
                     "0.0.0.0-255.255.255.255"]:
            with self.subTest(text=text):
                with self.assertRaisesRegex(ValueError, "Too many"):
                    parse_targets(text)


class Ipv6Tests(unittest.TestCase):
    def test_ipv6_is_rejected(self):
        for text in ["::1", "fe80::/64", "fe80::1-fe80::5"]:
            with self.subTest(text=text):
                with self.assertRaisesRegex(ValueError, "IPv4"):
                    parse_targets(text)


class SortKeyTests(unittest.TestCase):
    def test_addresses_sort_numerically(self):
        ips = ["10.0.0.100", "10.0.0.9", "10.0.0.20"]
        self.assertEqual(sorted(ips, key=ip_key),
                         ["10.0.0.9", "10.0.0.20", "10.0.0.100"])


if __name__ == "__main__":
    unittest.main()
