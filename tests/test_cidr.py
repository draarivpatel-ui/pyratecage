"""Strict CIDR parsing and membership tests."""

from __future__ import annotations

import dataclasses
import ipaddress
import unittest
from types import SimpleNamespace

from pyratecage import RateCageError, ip_in_cidr, parse_cidr, parse_ip_strict
from pyratecage.ip import prepare_trusted_proxies

from _support import add_matrix_tests

IPV4_MATRIX_ADDRESS = "192.168.128.129"
IPV4_PREFIXES = list(range(0, 33))
IPV6_MATRIX_ADDRESS = "2001:db8:abcd:1234:5678:9abc:def0:1234"
IPV6_PREFIXES = list(range(0, 129))

INVALID_CIDRS = [
    "",
    "/",
    "/24",
    "1.2.3.4/",
    "1.2.3.4//24",
    "1.2.3.4/24/1",
    "1.2.3.4/-1",
    "1.2.3.4/+1",
    "1.2.3.4/ 24",
    "1.2.3.4 /24",
    " 1.2.3.4/24",
    "1.2.3.4/24 ",
    "1.2.3.4\t/24",
    "1.2.3.4/\t24",
    "1.2.3.4/24\x00",
    "1.2.3.4/24\x7f",
    "1.2.3.4/08",
    "1.2.3.4/024",
    "1.2.3.4/00",
    "1.2.3.4/01",
    "1.2.3.4/033",
    "1.2.3.4/33",
    "1.2.3.4/999",
    "1.2.3.4/0x10",
    "1.2.3.4/1e1",
    "1.2.3.4/abc",
    "1.2.3.4/٢٤",
    "0177.0.0.1/32",
    "2130706433/32",
    "127.1/32",
    "1.2.3.256/32",
    "1.2.3/32",
    "1.2.3.4.5/32",
    "[]/0",
    "[::1]/128",
    "fe80::1%eth0/64",
    "2001:db8::1/0128",
    "2001:db8::1/064",
    "2001:db8::1/129",
    "2001:db8::1/999",
    "2001:db8::1/abc",
    "2001:db8::1/-1",
    "2001:db8::1/+64",
    "2001:db8::1/ 64",
    "2001:db8::1 /64",
    "2001:db8::1/64 ",
    "2001:db8::1\x00/64",
    "::ffff:192.0.2.1/0",
    "::ffff:192.0.2.1/32",
    "::ffff:192.0.2.1/64",
    "::ffff:192.0.2.1/95",
    "::ffff:192.0.2.1/129",
    "::ffff:192.0.2.1/0128",
]

MEMBERSHIP_CASES = [
    ("192.0.2.1", "192.0.2.1", True),
    ("192.0.2.1", "192.0.2.2", False),
    ("192.0.2.1", "192.0.2.1/32", True),
    ("192.0.2.1", "192.0.2.2/32", False),
    ("192.0.2.1", "0.0.0.0/0", True),
    ("255.255.255.255", "0.0.0.0/0", True),
    ("0.0.0.0", "0.0.0.0/0", True),
    ("10.0.0.1", "10.0.0.0/8", True),
    ("10.255.255.255", "10.0.0.0/8", True),
    ("11.0.0.0", "10.0.0.0/8", False),
    ("172.16.0.1", "172.16.0.0/12", True),
    ("172.31.255.255", "172.16.0.0/12", True),
    ("172.32.0.0", "172.16.0.0/12", False),
    ("192.168.1.1", "192.168.0.0/16", True),
    ("192.169.0.0", "192.168.0.0/16", False),
    ("192.0.2.129", "192.0.2.128/25", True),
    ("192.0.2.127", "192.0.2.128/25", False),
    ("192.0.2.128", "192.0.2.128/25", True),
    ("192.0.2.255", "192.0.2.128/25", True),
    ("192.0.3.0", "192.0.2.128/25", False),
    ("::1", "::1", True),
    ("::1", "::2", False),
    ("::1", "::1/128", True),
    ("::1", "::2/128", False),
    ("::1", "::/0", True),
    ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "::/0", True),
    ("2001:db8::1", "2001:db8::/32", True),
    ("2001:db8:ffff::1", "2001:db8::/32", True),
    ("2001:db9::1", "2001:db8::/32", False),
    ("2001:db8:abcd::1", "2001:db8:abcd::/48", True),
    ("2001:db8:abce::1", "2001:db8:abcd::/48", False),
    ("2001:db8:abcd:1234::1", "2001:db8:abcd:1234::/64", True),
    ("2001:db8:abcd:1235::1", "2001:db8:abcd:1234::/64", False),
    ("::ffff:192.0.2.1", "192.0.2.0/24", True),
    ("::ffff:192.0.2.1", "192.0.3.0/24", False),
    ("192.0.2.1", "::ffff:192.0.2.0/120", True),
    ("192.0.2.1", "::ffff:192.0.3.0/120", False),
    ("192.0.2.1", "::ffff:192.0.2.1/128", True),
    ("192.0.2.2", "::ffff:192.0.2.1/128", False),
    ("2001:db8::1", "192.0.2.0/24", False),
    ("192.0.2.1", "2001:db8::/32", False),
]

VALID_SPECIAL_CIDRS = [
    ("0.0.0.0/0", "0.0.0.0", 0),
    ("1.2.3.4/0", "0.0.0.0", 0),
    ("255.255.255.255/0", "0.0.0.0", 0),
    ("192.0.2.1/32", "192.0.2.1", 32),
    ("192.0.2.1", "192.0.2.1", 32),
    ("::/0", "::", 0),
    ("2001:db8::1/0", "::", 0),
    ("2001:db8::1/128", "2001:db8::1", 128),
    ("2001:db8::1", "2001:db8::1", 128),
    ("10.0.0.1/8", "10.0.0.0", 8),
    ("2001:db8:abcd:ffff::/64", "2001:db8:abcd:ffff::", 64),
]


def ipv4_network(address, prefix):
    value = int(ipaddress.IPv4Address(address))
    mask = 0 if prefix == 0 else ((1 << prefix) - 1) << (32 - prefix)
    return str(ipaddress.IPv4Address(value & mask))


def ipv6_network(address, prefix):
    value = int(ipaddress.IPv6Address(address))
    mask = 0 if prefix == 0 else ((1 << prefix) - 1) << (128 - prefix)
    return ipaddress.IPv6Address(value & mask).compressed


class TestIPv4CidrPrefixMatrix(unittest.TestCase):
    def check_prefix(self, prefix):
        cidr = parse_cidr(IPV4_MATRIX_ADDRESS + "/" + str(prefix))
        self.assertEqual(cidr.family, 4)
        self.assertEqual(cidr.bits, 32)
        self.assertEqual(cidr.prefix, prefix)
        self.assertEqual(cidr.network, ipv4_network(IPV4_MATRIX_ADDRESS, prefix))
        candidate_inside = ipaddress.IPv4Address(cidr.network)
        self.assertTrue(ip_in_cidr(str(candidate_inside), cidr))


add_matrix_tests(TestIPv4CidrPrefixMatrix, "ipv4_prefix", IPV4_PREFIXES, TestIPv4CidrPrefixMatrix.check_prefix)


class TestIPv6CidrPrefixMatrix(unittest.TestCase):
    def check_prefix(self, prefix):
        cidr = parse_cidr(IPV6_MATRIX_ADDRESS + "/" + str(prefix))
        self.assertEqual(cidr.family, 6)
        self.assertEqual(cidr.bits, 128)
        self.assertEqual(cidr.prefix, prefix)
        self.assertEqual(cidr.network, ipv6_network(IPV6_MATRIX_ADDRESS, prefix))
        self.assertTrue(ip_in_cidr(cidr.network, cidr))


add_matrix_tests(TestIPv6CidrPrefixMatrix, "ipv6_prefix", IPV6_PREFIXES, TestIPv6CidrPrefixMatrix.check_prefix)


class TestInvalidCidr(unittest.TestCase):
    def check_invalid(self, case):
        with self.assertRaises(RateCageError) as caught:
            parse_cidr(case)
        self.assertEqual(caught.exception.code, "ERR_RATECAGE_INVALID_CIDR")


add_matrix_tests(TestInvalidCidr, "invalid_cidr", INVALID_CIDRS, TestInvalidCidr.check_invalid)


class TestInvalidCidrTypes(unittest.TestCase):
    def check_type(self, case):
        with self.assertRaises(RateCageError):
            parse_cidr(case)


add_matrix_tests(TestInvalidCidrTypes, "invalid_cidr_type", [None, 0, 1, True, False, [], {}, object()], TestInvalidCidrTypes.check_type)


class TestMembershipMatrix(unittest.TestCase):
    def check_membership(self, case):
        ip, cidr, expected = case
        self.assertIs(ip_in_cidr(ip, cidr), expected)
        self.assertIs(ip_in_cidr(ip, parse_cidr(cidr)), expected)


add_matrix_tests(TestMembershipMatrix, "membership", MEMBERSHIP_CASES, TestMembershipMatrix.check_membership)


class TestSpecialCidrForms(unittest.TestCase):
    def check_special(self, case):
        source, network, prefix = case
        parsed = parse_cidr(source)
        self.assertEqual(parsed.network, network)
        self.assertEqual(parsed.prefix, prefix)
        self.assertEqual(parsed.input, source)


add_matrix_tests(TestSpecialCidrForms, "special_cidr", VALID_SPECIAL_CIDRS, TestSpecialCidrForms.check_special)


class TestCidrSpecificBehavior(unittest.TestCase):
    def test_cidr_result_is_frozen(self):
        parsed = parse_cidr("192.0.2.0/24")
        with self.assertRaises(dataclasses.FrozenInstanceError):
            parsed.prefix = 0

    def test_bare_ipv4_mapped_is_ipv4_host_cidr(self):
        parsed = parse_cidr("::ffff:192.0.2.1")
        self.assertEqual(parsed.family, 4)
        self.assertEqual(parsed.prefix, 32)
        self.assertEqual(parsed.network, "192.0.2.1")

    def test_mapped_slash_96_is_ipv4_universe(self):
        parsed = parse_cidr("::ffff:192.0.2.1/96")
        self.assertEqual(parsed.family, 4)
        self.assertEqual(parsed.prefix, 0)
        self.assertEqual(parsed.network, "0.0.0.0")

    def test_mapped_slash_97_is_ipv4_half_space(self):
        parsed = parse_cidr("::ffff:192.0.2.1/97")
        self.assertEqual(parsed.prefix, 1)
        self.assertFalse(ip_in_cidr("0.0.0.1", parsed))
        self.assertFalse(ip_in_cidr("127.255.255.255", parsed))
        self.assertTrue(ip_in_cidr("128.0.0.0", parsed))
        self.assertTrue(ip_in_cidr("255.255.255.255", parsed))

    def test_trusted_proxy_snapshot_is_immutable_copy(self):
        source = parse_cidr("10.0.0.0/8")
        mutable = SimpleNamespace(
            family=source.family,
            bits=source.bits,
            prefix=source.prefix,
            network=source.network,
            network_value=source.network_value,
            input=source.input,
        )
        prepared = prepare_trusted_proxies([mutable])
        mutable.prefix = 0
        mutable.network_value = 0
        self.assertEqual(prepared[0].prefix, 8)
        self.assertTrue(ip_in_cidr("10.1.2.3", prepared[0]))

    def test_trusted_proxy_rejects_string_as_container(self):
        with self.assertRaises(RateCageError):
            prepare_trusted_proxies("10.0.0.0/8")

    def test_trusted_proxy_cap(self):
        with self.assertRaises(RateCageError):
            prepare_trusted_proxies(["10.0.0.0/8"] * 257)

    def test_parsed_cidr_object_validation_rejects_incomplete(self):
        with self.assertRaises(RateCageError):
            ip_in_cidr("192.0.2.1", SimpleNamespace(family=4, bits=32, prefix=24))

    def test_oversized_cidr_rejected(self):
        with self.assertRaises(RateCageError):
            parse_cidr("1" * 61)


if __name__ == "__main__":
    unittest.main()
