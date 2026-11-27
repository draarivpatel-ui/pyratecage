"""Strict IPv4 and IPv6 parser, normalization, and bucketing tests."""

from __future__ import annotations

import ipaddress
import unittest

from pyratecage import RateCageError, normalize_ip, parse_ip_strict

from _support import add_matrix_tests


VALID_IPV4 = [
    "0.0.0.0",
    "0.0.0.1",
    "1.2.3.4",
    "9.255.0.1",
    "10.0.0.1",
    "10.255.255.254",
    "127.0.0.1",
    "127.255.255.254",
    "172.16.0.1",
    "172.31.255.254",
    "192.0.2.1",
    "192.168.1.20",
    "198.51.100.20",
    "203.0.113.10",
    "223.255.255.1",
    "224.0.0.1",
    "239.255.255.255",
    "240.0.0.1",
    "255.255.255.255",
]
for first in (0, 1, 2, 9, 10, 11, 99, 100, 127, 128, 191, 192, 223, 224, 254, 255):
    for second in (0, 1, 127, 255):
        VALID_IPV4.append(str(first) + "." + str(second) + ".3.4")
VALID_IPV4 = list(dict.fromkeys(VALID_IPV4))

INVALID_IPV4 = [
    "",
    ".",
    "..",
    "...",
    "1",
    "1.2",
    "1.2.3",
    "1.2.3.4.5",
    "2130706433",
    "0177.0.0.1",
    "0177.0.1",
    "0x7f.0.0.1",
    "0x7f000001",
    "127.1",
    "127.0.1",
    "01.2.3.4",
    "001.2.3.4",
    "1.02.3.4",
    "1.2.003.4",
    "1.2.3.04",
    "00.0.0.0",
    "000.000.000.000",
    "+1.2.3.4",
    "-1.2.3.4",
    "1.-2.3.4",
    "1.+2.3.4",
    "1.2.3.4:80",
    "[1.2.3.4]",
    "1.2.3.4/32",
    "1..3.4",
    "1...4",
    "1.2..4",
    ".1.2.3",
    "1.2.3.",
    "1.2.3.4.",
    ".1.2.3.4",
    "a.b.c.d",
    "1.2.3.x",
    "1e0.2.3.4",
    "1_0.2.3.4",
    "１２３.0.0.1",
    "١٢٣.0.0.1",
]
INVALID_IPV4.extend("1.2.3." + str(number) for number in range(256, 291))
INVALID_IPV4.extend(str(number) + ".2.3.4" for number in range(256, 291))
INVALID_IPV4.extend(
    [
        " 1.2.3.4",
        "1.2.3.4 ",
        "\t1.2.3.4",
        "1.2.3.4\t",
        "\n1.2.3.4",
        "1.2.3.4\n",
        "\r1.2.3.4",
        "1.2.3.4\r",
        "1.2. 3.4",
        "1.2.3 .4",
        "1.2.3.4\x00",
        "1.2.3.4\x01",
        "1.2.3.4\x07",
        "1.2.3.4\x0b",
        "1.2.3.4\x0c",
        "1.2.3.4\x1f",
        "1.2.3.4\x7f",
    ]
)

VALID_IPV6 = [
    ("::", "::"),
    ("0:0:0:0:0:0:0:0", "::"),
    ("::1", "::1"),
    ("0:0:0:0:0:0:0:1", "::1"),
    ("2001:0db8:0000:0000:0000:ff00:0042:8329", "2001:db8::ff00:42:8329"),
    ("2001:DB8::FF00:42:8329", "2001:db8::ff00:42:8329"),
    ("2001:0:0:1:0:0:1:1", "2001::1:0:0:1:1"),
    ("0:0:1:0:0:1:0:0", "::1:0:0:1:0:0"),
    ("1:0:0:2:0:0:3:4", "1::2:0:0:3:4"),
    ("fe80::1", "fe80::1"),
    ("fe80:0000:0000:0000:0000:0000:0000:0001", "fe80::1"),
    ("ff02::2", "ff02::2"),
    ("64:ff9b::192.0.2.33", "64:ff9b::c000:221"),
    ("2001:db8:abcd:1234:5678:9abc:def0:1234", "2001:db8:abcd:1234:5678:9abc:def0:1234"),
    ("1::", "1::"),
    ("::ffff", "::ffff"),
    ("ffff::", "ffff::"),
    ("abcd:ef01:2345:6789:abcd:ef01:2345:6789", "abcd:ef01:2345:6789:abcd:ef01:2345:6789"),
]

INVALID_IPV6 = [
    ":",
    ":::",
    ":::",
    "1::2::3",
    "::1::",
    "1:2:3:4:5:6:7",
    "1:2:3:4:5:6:7:8:9",
    "1:2:3:4:5:6:7:8:",
    ":1:2:3:4:5:6:7:8",
    "gggg::1",
    "12345::1",
    "-1::1",
    "+1::1",
    "fe80::1%eth0",
    "fe80::1%1",
    "[::1]",
    "[2001:db8::1]",
    "::1/128",
    "2001:db8::1/64",
    "2001:db8::1:port",
    "2001:db8::g1",
    "2001:db8::1z",
    "2001.db8::1",
    "2001:db8:192.0.2.1",
    "::ffff:0177.0.0.1",
    "::ffff:192.0.2.256",
    "::ffff:192.0.2",
    "::ffff:192.0.2.1.2",
    "64:ff9b::0177.0.0.1",
    "64:ff9b::192.0.2.256",
    " 2001:db8::1",
    "2001:db8::1 ",
    "\t2001:db8::1",
    "2001:db8::1\n",
    "2001:db8::1\r",
    "2001:db8::1\x00",
    "2001:db8::1\x7f",
]

MAPPED_IPV6 = [
    "::ffff:192.0.2.1",
    "::FFFF:192.0.2.1",
    "0:0:0:0:0:ffff:192.0.2.1",
    "0000:0000:0000:0000:0000:ffff:192.0.2.1",
    "::ffff:c000:201",
    "::ffff:C000:201",
    "::ffff:c000:0201",
    "0:0:0:0:0:ffff:c000:0201",
]

PREFIX_MATRIX_ADDRESS = "2001:db8:abcd:1234:5678:9abc:def0:1234"
PREFIX_CASES = list(range(0, 129))

INVALID_PREFIXES = [
    True,
    1.0,
    64.0,
    -1,
    129,
    1000,
    "64",
    "false",
    object(),
    [],
    {},
]


class TestValidIPv4(unittest.TestCase):
    def check_valid(self, case):
        parsed = parse_ip_strict(case)
        self.assertEqual(parsed.family, 4)
        self.assertEqual(parsed.source_family, 4)
        self.assertEqual(parsed.bits, 32)
        self.assertEqual(parsed.canonical, case)
        self.assertFalse(parsed.ipv4_mapped)
        self.assertEqual(normalize_ip(case), case)


add_matrix_tests(TestValidIPv4, "valid_ipv4", VALID_IPV4, TestValidIPv4.check_valid)


class TestInvalidIPv4(unittest.TestCase):
    def check_invalid(self, case):
        with self.assertRaises(RateCageError) as caught:
            parse_ip_strict(case)
        self.assertEqual(caught.exception.code, "ERR_RATECAGE_INVALID_IP")


add_matrix_tests(TestInvalidIPv4, "invalid_ipv4", INVALID_IPV4, TestInvalidIPv4.check_invalid)


class TestInvalidIPTypes(unittest.TestCase):
    def check_type(self, case):
        with self.assertRaises(RateCageError):
            parse_ip_strict(case)


add_matrix_tests(
    TestInvalidIPTypes,
    "invalid_ip_type",
    [None, 0, 1, True, False, 1.5, b"1.2.3.4", [], {}, object()],
    TestInvalidIPTypes.check_type,
)


class TestIPv6Canonical(unittest.TestCase):
    def check_ipv6(self, case):
        source, canonical = case
        parsed = parse_ip_strict(source)
        self.assertEqual(parsed.family, 6)
        self.assertEqual(parsed.source_family, 6)
        self.assertEqual(parsed.bits, 128)
        self.assertEqual(parsed.canonical, canonical)
        self.assertFalse(parsed.ipv4_mapped)
        self.assertEqual(normalize_ip(source), canonical)


add_matrix_tests(TestIPv6Canonical, "canonical_ipv6", VALID_IPV6, TestIPv6Canonical.check_ipv6)


class TestInvalidIPv6(unittest.TestCase):
    def check_invalid(self, case):
        with self.assertRaises(RateCageError):
            parse_ip_strict(case)


add_matrix_tests(TestInvalidIPv6, "invalid_ipv6", INVALID_IPV6, TestInvalidIPv6.check_invalid)


class TestMappedIPv6(unittest.TestCase):
    def check_mapped(self, case):
        parsed = parse_ip_strict(case)
        self.assertEqual(parsed.family, 4)
        self.assertEqual(parsed.source_family, 6)
        self.assertTrue(parsed.ipv4_mapped)
        self.assertEqual(parsed.canonical, "192.0.2.1")
        self.assertEqual(normalize_ip(case), "192.0.2.1")


add_matrix_tests(TestMappedIPv6, "mapped_ipv6", MAPPED_IPV6, TestMappedIPv6.check_mapped)


class TestIPv6PrefixMatrix(unittest.TestCase):
    def check_prefix(self, prefix):
        actual = normalize_ip(PREFIX_MATRIX_ADDRESS, ipv6_prefix=prefix)
        value = int(ipaddress.IPv6Address(PREFIX_MATRIX_ADDRESS))
        if prefix == 0:
            network = 0
        else:
            mask = ((1 << prefix) - 1) << (128 - prefix)
            network = value & mask
        expected = ipaddress.IPv6Address(network).compressed
        self.assertEqual(actual, expected)


add_matrix_tests(TestIPv6PrefixMatrix, "ipv6_prefix", PREFIX_CASES, TestIPv6PrefixMatrix.check_prefix)


class TestInvalidPrefixValues(unittest.TestCase):
    def check_invalid(self, case):
        with self.assertRaises(RateCageError):
            normalize_ip(PREFIX_MATRIX_ADDRESS, ipv6_prefix=case)


add_matrix_tests(TestInvalidPrefixValues, "invalid_prefix", INVALID_PREFIXES, TestInvalidPrefixValues.check_invalid)


class TestNormalizationSpecificBehavior(unittest.TestCase):
    def test_default_normalize_does_not_bucket_ipv6(self):
        self.assertEqual(normalize_ip("2001:db8:abcd:1234::99"), "2001:db8:abcd:1234::99")

    def test_ipv6_prefix_false_does_not_bucket(self):
        self.assertEqual(normalize_ip("2001:db8:abcd:1234::99", ipv6_prefix=False), "2001:db8:abcd:1234::99")

    def test_ipv6_prefix_none_does_not_bucket(self):
        self.assertEqual(normalize_ip("2001:db8:abcd:1234::99", ipv6_prefix=None), "2001:db8:abcd:1234::99")

    def test_ipv6_prefix_64_buckets_interface_identifier(self):
        self.assertEqual(normalize_ip("2001:db8:abcd:1234::99", ipv6_prefix=64), "2001:db8:abcd:1234::")

    def test_ipv6_prefix_0_buckets_all_ipv6(self):
        self.assertEqual(normalize_ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", ipv6_prefix=0), "::")

    def test_ipv6_prefix_128_preserves_host(self):
        value = "2001:db8:abcd:1234:5678:9abc:def0:1234"
        self.assertEqual(normalize_ip(value, ipv6_prefix=128), value)

    def test_ipv4_prefix_option_is_ignored(self):
        self.assertEqual(normalize_ip("192.0.2.1", ipv6_prefix=64), "192.0.2.1")

    def test_oversized_input_rejected(self):
        with self.assertRaises(RateCageError):
            parse_ip_strict("1" * 46)


if __name__ == "__main__":
    unittest.main()
