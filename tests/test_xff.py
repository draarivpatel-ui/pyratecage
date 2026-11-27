"""Forwarded-header trust, precedence, and failure-closed extraction tests."""

from __future__ import annotations

import unittest
from types import SimpleNamespace

from pyratecage import RateCageError, extract_client_ip, parse_cidr
from pyratecage.ip import prepare_trusted_proxies

from _support import add_matrix_tests

TRUST10 = ["10.0.0.0/8"]

DEFAULT_IGNORE_CASES = [
    ("203.0.113.10", "198.51.100.20"),
    ("203.0.113.10", "198.51.100.20, 10.0.0.9"),
    ("203.0.113.10", "not-an-ip"),
    ("203.0.113.10", ""),
    ("192.0.2.10", "10.0.0.1"),
    ("2001:db8::10", "198.51.100.20"),
]

XFF_MALFORMED = [
    "",
    " ",
    ",",
    ",198.51.100.20",
    "198.51.100.20,",
    "198.51.100.20,,10.0.0.9",
    "198.51.100.20, ,10.0.0.9",
    "not-an-ip",
    "unknown",
    "_hidden",
    "0177.0.0.1",
    "2130706433",
    "127.1",
    "1.2.3.256",
    "1.2.3.4:80",
    "[::1",
    "::1]",
    "[::1]]",
    "[[::1]",
    "[not-ip]",
    "fe80::1%eth0",
    "198.51.100.20\x00",
    "198.51.100.20\x1f",
    "198.51.100.20\x7f",
    "198.51.100.20\n",
    "198.51.100.20\r",
    "198.51.100.20,not-ip",
    "\u00a0198.51.100.20\u00a0",
    "\x85198.51.100.20\x85",
]

XFF_NON_STRING = [None, 0, 1, True, False, [], {}, object()]

RIGHT_TO_LEFT_CASES = [
    ("198.51.100.20, 10.0.0.9", "198.51.100.20"),
    ("198.51.100.20, 203.0.113.5, 10.0.0.9", "203.0.113.5"),
    ("198.51.100.20, 203.0.113.5", "203.0.113.5"),
    ("198.51.100.20", "198.51.100.20"),
    ("10.0.0.1, 10.0.0.2, 10.0.0.8", "10.0.0.1"),
    ("10.0.0.1, 198.51.100.20, 10.0.0.8", "198.51.100.20"),
    ("198.51.100.20,10.0.0.9", "198.51.100.20"),
    (" 198.51.100.20 , 10.0.0.9 ", "198.51.100.20"),
    ("[2001:db8:abcd:1234::99], 10.0.0.9", "2001:db8:abcd:1234::"),
    ("::ffff:198.51.100.20, 10.0.0.9", "198.51.100.20"),
]

FORWARDED_VALID = [
    ("for=198.51.100.20", "198.51.100.20"),
    ('for="198.51.100.20"', "198.51.100.20"),
    ("for=198.51.100.20:1234", "198.51.100.20"),
    ('for="198.51.100.20:1234"', "198.51.100.20"),
    ("FOR=198.51.100.20", "198.51.100.20"),
    ("proto=https;for=198.51.100.20", "198.51.100.20"),
    ("for=198.51.100.20;proto=https", "198.51.100.20"),
    ("by=203.0.113.1;for=198.51.100.20;host=example.com", "198.51.100.20"),
    ("for=198.51.100.20, for=10.0.0.9", "198.51.100.20"),
    ("for=198.51.100.20, for=203.0.113.5, for=10.0.0.9", "203.0.113.5"),
    ("for=[2001:db8:abcd:1234::99]", "2001:db8:abcd:1234::"),
    ('for="[2001:db8:abcd:1234::99]:443"', "2001:db8:abcd:1234::"),
    ('for="[2001:db8:abcd:1234::99]"', "2001:db8:abcd:1234::"),
    ("for=::ffff:198.51.100.20", "198.51.100.20"),
    ('for="198.51.100.20";proto="https;still-quoted"', "198.51.100.20"),
]

FORWARDED_INVALID = [
    "",
    " ",
    "for=",
    "for=unknown",
    "for=_hidden",
    "for=0177.0.0.1",
    "for=2130706433",
    "for=127.1",
    "for=1.2.3.256",
    "for=not-an-ip",
    "for=198.51.100.20=extra",
    "for=198.51.100.20;for=203.0.113.5",
    "for",
    "=198.51.100.20",
    ";for=198.51.100.20",
    "for=198.51.100.20;",
    "for=198.51.100.20;;proto=https",
    'for="198.51.100.20',
    'for=198.51.100.20"',
    'for="198.51.100.20"x',
    'for="198.51.100.20\\"',
    'for="198.51.100.20\\x"',
    "for=198.51.100.20:abc",
    "for=198.51.100.20:65536",
    "for=[2001:db8::1]:abc",
    "for=[2001:db8::1]:65536",
    "for=[2001:db8::1]x",
    "for=fe80::1%eth0",
    "for=198.51.100.20\x00",
    "for=198.51.100.20\n",
    "proto=https;for",
    "proto=https;for=",
    "\u00a0for=198.51.100.20\u00a0",
    "for\u00a0=198.51.100.20",
    "for=\u00a0198.51.100.20\u00a0",
    "for=198.51.100.20\udc80",
]

INVALID_EXTRACTION_OPTIONS = [
    {"trusted_proxies": "10.0.0.0/8"},
    {"trusted_proxies": ["bad-cidr"]},
    {"trusted_proxies": ["10.0.0.0/8"] * 257},
    {"max_forwarded_hops": 0},
    {"max_forwarded_hops": 129},
    {"max_forwarded_hops": 1.0},
    {"max_forwarded_hops": True},
    {"max_forwarded_header_bytes": 63},
    {"max_forwarded_header_bytes": 16385},
    {"max_forwarded_header_bytes": 2048.0},
    {"ipv6_prefix": -1},
    {"ipv6_prefix": 129},
    {"ipv6_prefix": 64.0},
    {"ipv6_prefix": True},
]


class TestDefaultIgnoresForwardedHeaders(unittest.TestCase):
    def check_default(self, case):
        socket, xff = case
        expected = socket if socket.count(":") < 2 else socket.rsplit(":", 1)[0] + ":"
        if socket == "2001:db8::10":
            expected = "2001:db8::"
        self.assertEqual(extract_client_ip(socket, xff), expected)


add_matrix_tests(TestDefaultIgnoresForwardedHeaders, "default_ignore", DEFAULT_IGNORE_CASES, TestDefaultIgnoresForwardedHeaders.check_default)


class TestMalformedXff(unittest.TestCase):
    def check_malformed(self, case):
        self.assertEqual(extract_client_ip("10.0.0.8", case, trusted_proxies=TRUST10), "10.0.0.8")


add_matrix_tests(TestMalformedXff, "malformed_xff", XFF_MALFORMED, TestMalformedXff.check_malformed)
add_matrix_tests(TestMalformedXff, "nonstring_xff", XFF_NON_STRING, TestMalformedXff.check_malformed)


class TestRightToLeft(unittest.TestCase):
    def check_chain(self, case):
        xff, expected = case
        self.assertEqual(extract_client_ip("10.0.0.8", xff, trusted_proxies=TRUST10), expected)


add_matrix_tests(TestRightToLeft, "right_to_left", RIGHT_TO_LEFT_CASES, TestRightToLeft.check_chain)


class TestForwardedValid(unittest.TestCase):
    def check_forwarded(self, case):
        header, expected = case
        self.assertEqual(extract_client_ip("10.0.0.8", forwarded=header, trusted_proxies=TRUST10), expected)


add_matrix_tests(TestForwardedValid, "forwarded_valid", FORWARDED_VALID, TestForwardedValid.check_forwarded)


class TestForwardedInvalid(unittest.TestCase):
    def check_forwarded(self, case):
        self.assertEqual(extract_client_ip("10.0.0.8", forwarded=case, trusted_proxies=TRUST10), "10.0.0.8")


add_matrix_tests(TestForwardedInvalid, "forwarded_invalid", FORWARDED_INVALID, TestForwardedInvalid.check_forwarded)


class TestInvalidExtractionOptions(unittest.TestCase):
    def check_option(self, case):
        kwargs = dict(case)
        with self.assertRaises(RateCageError):
            extract_client_ip("10.0.0.8", "198.51.100.20", **kwargs)


add_matrix_tests(TestInvalidExtractionOptions, "invalid_option", INVALID_EXTRACTION_OPTIONS, TestInvalidExtractionOptions.check_option)


class TestExtractionSpecificBehavior(unittest.TestCase):
    def test_untrusted_socket_ignores_even_valid_chain(self):
        self.assertEqual(
            extract_client_ip("203.0.113.10", "198.51.100.20", trusted_proxies=TRUST10),
            "203.0.113.10",
        )

    def test_empty_trusted_proxies_is_default(self):
        self.assertEqual(
            extract_client_ip("10.0.0.8", "198.51.100.20", trusted_proxies=[]),
            "10.0.0.8",
        )

    def test_xff_present_invalid_never_falls_back_to_forwarded(self):
        self.assertEqual(
            extract_client_ip(
                "10.0.0.8",
                "malformed",
                forwarded="for=198.51.100.20",
                trusted_proxies=TRUST10,
            ),
            "10.0.0.8",
        )

    def test_xff_none_explicitly_present_never_falls_back(self):
        self.assertEqual(
            extract_client_ip(
                "10.0.0.8",
                None,
                forwarded="for=198.51.100.20",
                trusted_proxies=TRUST10,
            ),
            "10.0.0.8",
        )

    def test_forwarded_used_when_xff_absent(self):
        self.assertEqual(
            extract_client_ip("10.0.0.8", forwarded="for=198.51.100.20", trusted_proxies=TRUST10),
            "198.51.100.20",
        )

    def test_exact_trusted_proxy_ip(self):
        self.assertEqual(
            extract_client_ip("10.0.0.8", "198.51.100.20", trusted_proxies=["10.0.0.8"]),
            "198.51.100.20",
        )

    def test_neighbor_ip_not_trusted_by_exact_entry(self):
        self.assertEqual(
            extract_client_ip("10.0.0.9", "198.51.100.20", trusted_proxies=["10.0.0.8"]),
            "10.0.0.9",
        )

    def test_mapped_socket_matches_ipv4_trust_range(self):
        self.assertEqual(
            extract_client_ip("::ffff:10.0.0.8", "198.51.100.20", trusted_proxies=TRUST10),
            "198.51.100.20",
        )

    def test_mapped_trust_entry_matches_ipv4_socket(self):
        self.assertEqual(
            extract_client_ip("10.0.0.8", "198.51.100.20", trusted_proxies=["::ffff:10.0.0.0/120"]),
            "198.51.100.20",
        )

    def test_ipv6_trust_and_default_bucketing(self):
        self.assertEqual(
            extract_client_ip(
                "2001:db8:aaaa::8",
                "2001:db8:bbbb:cccc::99",
                trusted_proxies=["2001:db8:aaaa::/64"],
            ),
            "2001:db8:bbbb:cccc::",
        )

    def test_ipv6_prefix_false_preserves_rotating_interface_id(self):
        self.assertEqual(
            extract_client_ip(
                "2001:db8:aaaa::8",
                "2001:db8:bbbb:cccc::99",
                trusted_proxies=["2001:db8:aaaa::/64"],
                ipv6_prefix=False,
            ),
            "2001:db8:bbbb:cccc::99",
        )

    def test_ipv6_prefix_zero(self):
        self.assertEqual(
            extract_client_ip(
                "2001:db8:aaaa::8",
                "ffff:ffff:ffff:ffff::99",
                trusted_proxies=["2001:db8:aaaa::/64"],
                ipv6_prefix=0,
            ),
            "::",
        )

    def test_hop_cap_drops_leftmost_attacker_claims(self):
        trusted_entries = ["10.0.0.0/8"]
        chain_ips = ["198.51.100." + str(index) for index in range(1, 21)]
        trusted_entries.extend(chain_ips[4:])
        header = ", ".join(chain_ips)
        self.assertEqual(
            extract_client_ip("10.0.0.8", header, trusted_proxies=trusted_entries, max_forwarded_hops=16),
            "198.51.100.5",
        )

    def test_hop_cap_one_keeps_only_rightmost_hop(self):
        self.assertEqual(
            extract_client_ip(
                "10.0.0.8",
                "198.51.100.1, 203.0.113.5",
                trusted_proxies=TRUST10,
                max_forwarded_hops=1,
            ),
            "203.0.113.5",
        )

    def test_header_byte_cap_rejects_oversized_chain(self):
        header = "198.51.100.20, " + ("1," * 100) + "10.0.0.9"
        self.assertEqual(
            extract_client_ip("10.0.0.8", header, trusted_proxies=TRUST10, max_forwarded_header_bytes=64),
            "10.0.0.8",
        )

    def test_header_byte_cap_boundary(self):
        first = "198.51.100.20"
        filler = "9.9.9.9"
        header = first
        while len((header + ", " + filler + ", 10.0.0.9").encode("utf-8")) <= 64:
            header += ", " + filler
        header += ", 10.0.0.9"
        self.assertLessEqual(len(header.encode("utf-8")), 64)
        self.assertEqual(
            extract_client_ip("10.0.0.8", header, trusted_proxies=TRUST10 + ["9.9.9.9"], max_forwarded_header_bytes=64),
            "198.51.100.20" if header.startswith(first) else "10.0.0.8",
        )

    def test_unicode_counts_against_byte_cap(self):
        header = "198.51.100.20, é"
        self.assertEqual(
            extract_client_ip("10.0.0.8", header, trusted_proxies=TRUST10, max_forwarded_header_bytes=64),
            "10.0.0.8",
        )

    def test_proxy_snapshot_not_widened_by_caller_mutation(self):
        entries = ["10.0.0.8"]
        prepared = prepare_trusted_proxies(entries)
        entries[0] = "0.0.0.0/0"
        entries.append("192.0.2.0/24")
        self.assertEqual(
            extract_client_ip("10.0.0.9", "198.51.100.20", trusted_proxies=prepared),
            "10.0.0.9",
        )
        self.assertEqual(
            extract_client_ip("10.0.0.8", "198.51.100.20", trusted_proxies=prepared),
            "198.51.100.20",
        )

    def test_parsed_cidr_snapshot_not_widened_by_source_object_mutation(self):
        source = parse_cidr("10.0.0.8")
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
        self.assertEqual(
            extract_client_ip("10.0.0.9", "198.51.100.20", trusted_proxies=prepared),
            "10.0.0.9",
        )

    def test_invalid_socket_type_raises(self):
        with self.assertRaises(RateCageError):
            extract_client_ip(None)

    def test_invalid_socket_value_raises(self):
        with self.assertRaises(RateCageError):
            extract_client_ip("0177.0.0.1")

    def test_surrogate_xff_fails_closed_without_unicode_crash(self):
        self.assertEqual(
            extract_client_ip(
                "10.0.0.8",
                "198.51.100.20\udc80",
                forwarded="for=198.51.100.20",
                trusted_proxies=TRUST10,
            ),
            "10.0.0.8",
        )

    def test_surrogate_forwarded_fails_closed_without_unicode_crash(self):
        self.assertEqual(
            extract_client_ip("10.0.0.8", forwarded="for=198.51.100.20\udc80", trusted_proxies=TRUST10),
            "10.0.0.8",
        )


if __name__ == "__main__":
    unittest.main()
