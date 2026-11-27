"""Static rate-limit configuration linter tests."""

from __future__ import annotations

import dataclasses
import unittest

from pyratecage import lint_rate_limit_config

from _support import add_matrix_tests


def codes(config):
    return [finding.code for finding in lint_rate_limit_config(config)]


UNBOUNDED_MAX_KEYS = [
    None,
    False,
    True,
    0,
    -1,
    0.5,
    1.5,
    float("nan"),
    float("inf"),
    "50000",
    [],
    {},
    1000001,
]

TRUST_ALL_CONFIGS = [
    {"trustedProxies": True},
    {"trustedProxies": "*"},
    {"trustedProxies": "all"},
    {"trustedProxies": ["*"]},
    {"trustedProxies": ["all"]},
    {"trustedProxies": ["0.0.0.0/0"]},
    {"trustedProxies": ["::/0"]},
    {"trustedProxies": ["10.0.0.0/8", "::/0"]},
    {"trusted_proxies": ["0.0.0.0/0"]},
]

INVALID_TRUSTED_PROXIES = [
    {"trustedProxies": [None]},
    {"trustedProxies": [True]},
    {"trustedProxies": [1]},
    {"trustedProxies": [[]]},
    {"trustedProxies": [{}]},
    {"trustedProxies": ["bad-cidr"]},
    {"trustedProxies": ["0177.0.0.1"]},
    {"trustedProxies": ["127.1"]},
    {"trustedProxies": ["10.0.0.0/08"]},
    {"trustedProxies": ["fe80::1%eth0"]},
    {"trustedProxies": "10.0.0.0/8"},
    {"trustedProxies": 1},
    {"trustedProxies": {"cidr": "10.0.0.0/8"}},
]

IPV6_BYPASS_VALUES = [False, None, 128, 129, 128.0, "128"]

FAIL_OPEN_CONFIGS = [
    {"onStoreError": "allow"},
    {"on_store_error": "allow"},
    {"failOpen": True},
    {"fail_open": True},
    {"store": {"onStoreError": "allow"}},
    {"store": {"on_store_error": "allow"}},
    {"store": {"failOpen": True}},
    {"store": {"fail_open": True}},
]

EXCESSIVE_CONFIGS = [
    {"limit": 100001},
    {"limit": 1000000},
    {"windowMs": 3600001},
    {"window_ms": 3600001},
    {"windowSeconds": 3601},
    {"window_seconds": 3601},
]

INVALID_COST_CONFIGS = [True, False, 0, -1, 1.5, "1", None, [], {}, 1000001]

SAFE_BASE = {"maxKeys": 50000, "trustedProxies": ["10.0.0.0/8"]}


class TestInvalidJson(unittest.TestCase):
    def test_malformed_json_string(self):
        self.assertEqual(codes("{bad"), ["RATECAGE_INVALID_JSON"])

    def test_duplicate_json_key(self):
        self.assertEqual(codes('{"maxKeys":1,"maxKeys":2}'), ["RATECAGE_INVALID_JSON"])

    def test_nonstandard_nan(self):
        self.assertEqual(codes('{"maxKeys":NaN}'), ["RATECAGE_INVALID_JSON"])

    def test_nonstandard_infinity(self):
        self.assertEqual(codes('{"maxKeys":Infinity}'), ["RATECAGE_INVALID_JSON"])

    def test_json_too_large(self):
        self.assertEqual(codes(" " * 1048577), ["RATECAGE_INVALID_JSON"])

    def test_valid_json_string(self):
        self.assertEqual(codes('{"maxKeys":50000}'), [])

    def test_top_level_array(self):
        self.assertEqual(codes([]), ["RATECAGE_INVALID_CONFIG"])

    def test_top_level_string_json(self):
        self.assertEqual(codes('"text"'), ["RATECAGE_INVALID_CONFIG"])

    def test_top_level_none(self):
        self.assertEqual(codes(None), ["RATECAGE_INVALID_CONFIG"])

    def test_surrogate_text_is_invalid_json_not_a_unicode_crash(self):
        self.assertEqual(codes("\udc80"), ["RATECAGE_INVALID_JSON"])

    def test_deep_json_nesting_is_rejected_cleanly(self):
        depth = 1500
        text = '{"a":' * depth + "0" + "}" * depth
        self.assertEqual(codes(text), ["RATECAGE_INVALID_JSON"])


class TestMissingAndUnboundedCaps(unittest.TestCase):
    def test_missing_key_cap_warning(self):
        findings = lint_rate_limit_config({})
        self.assertEqual([finding.code for finding in findings], ["RATECAGE_MISSING_KEY_CAP"])
        self.assertEqual(findings[0].severity, "warning")
        self.assertEqual(findings[0].path, "$.maxKeys")

    def test_valid_key_cap_alone_has_no_findings(self):
        self.assertEqual(lint_rate_limit_config({"maxKeys": 50000}), ())

    def test_valid_snake_key_cap_alone_has_no_findings(self):
        self.assertEqual(lint_rate_limit_config({"max_keys": 50000}), ())

    def test_valid_store_key_cap_alone_has_no_findings(self):
        self.assertEqual(lint_rate_limit_config({"store": {"maxKeys": 50000}}), ())

    def check_unbounded(self, value):
        found = codes({"maxKeys": value})
        self.assertIn("RATECAGE_UNBOUNDED_STORE", found)

    def test_non_integer_store_nested_cap(self):
        found = codes({"store": {"maxKeys": 1.5}})
        self.assertIn("RATECAGE_UNBOUNDED_STORE", found)


add_matrix_tests(TestMissingAndUnboundedCaps, "unbounded_cap", UNBOUNDED_MAX_KEYS, TestMissingAndUnboundedCaps.check_unbounded)


class TestTrustedProxyFindings(unittest.TestCase):
    def check_trust_all(self, config):
        merged = dict(SAFE_BASE)
        merged.update(config)
        self.assertIn("RATECAGE_TRUST_ALL_PROXIES", codes(merged))


add_matrix_tests(TestTrustedProxyFindings, "trust_all", TRUST_ALL_CONFIGS, TestTrustedProxyFindings.check_trust_all)


class TestInvalidTrustedProxyEntries(unittest.TestCase):
    def check_invalid(self, config):
        merged = dict(SAFE_BASE)
        merged.update(config)
        self.assertIn("RATECAGE_INVALID_TRUSTED_PROXY", codes(merged))


add_matrix_tests(TestInvalidTrustedProxyEntries, "invalid_trusted_proxy", INVALID_TRUSTED_PROXIES, TestInvalidTrustedProxyEntries.check_invalid)


class TestIPv6BypassFindings(unittest.TestCase):
    def check_bypass(self, value):
        config = dict(SAFE_BASE)
        config["ipv6Prefix"] = value
        self.assertIn("RATECAGE_IPV6_HOST_BUCKET_BYPASS", codes(config))


add_matrix_tests(TestIPv6BypassFindings, "ipv6_bypass", IPV6_BYPASS_VALUES, TestIPv6BypassFindings.check_bypass)


class TestFailOpenFindings(unittest.TestCase):
    def check_fail_open(self, config):
        merged = dict(SAFE_BASE)
        merged.update(config)
        self.assertIn("RATECAGE_FAIL_OPEN_STORE", codes(merged))


add_matrix_tests(TestFailOpenFindings, "fail_open", FAIL_OPEN_CONFIGS, TestFailOpenFindings.check_fail_open)


class TestExcessiveWindowOrLimit(unittest.TestCase):
    def check_excessive(self, config):
        merged = dict(SAFE_BASE)
        merged.update(config)
        self.assertIn("RATECAGE_EXCESSIVE_WINDOW_OR_LIMIT", codes(merged))


add_matrix_tests(TestExcessiveWindowOrLimit, "excessive", EXCESSIVE_CONFIGS, TestExcessiveWindowOrLimit.check_excessive)


class TestInvalidCostConfigs(unittest.TestCase):
    def check_cost(self, value):
        config = dict(SAFE_BASE)
        config["cost"] = value
        self.assertIn("RATECAGE_INVALID_COST", codes(config))


add_matrix_tests(TestInvalidCostConfigs, "invalid_cost_config", INVALID_COST_CONFIGS, TestInvalidCostConfigs.check_cost)


class TestLinterSpecificBehavior(unittest.TestCase):
    def test_safe_config_has_no_findings(self):
        self.assertEqual(lint_rate_limit_config(SAFE_BASE), ())

    def test_safe_snake_config_has_no_findings(self):
        self.assertEqual(lint_rate_limit_config({"max_keys": 50000, "trusted_proxies": ["10.0.0.0/8"]}), ())

    def test_cidr_zero_inside_array_is_trust_all(self):
        config = dict(SAFE_BASE)
        config["trustedProxies"] = ["10.0.0.0/8", "192.0.2.0/0"]
        self.assertIn("RATECAGE_TRUST_ALL_PROXIES", codes(config))

    def test_ipv6_prefix_64_is_safe(self):
        config = dict(SAFE_BASE)
        config["ipv6Prefix"] = 64
        self.assertEqual(lint_rate_limit_config(config), ())

    def test_ipv6_prefix_0_is_not_host_bypass(self):
        config = dict(SAFE_BASE)
        config["ipv6Prefix"] = 0
        self.assertNotIn("RATECAGE_IPV6_HOST_BUCKET_BYPASS", codes(config))

    def test_on_store_error_deny_is_safe(self):
        config = dict(SAFE_BASE)
        config["onStoreError"] = "deny"
        self.assertEqual(lint_rate_limit_config(config), ())

    def test_unknown_algorithm(self):
        config = dict(SAFE_BASE)
        config["algorithm"] = "leaky-bucket"
        self.assertIn("RATECAGE_UNKNOWN_ALGORITHM", codes(config))

    def test_supported_algorithms_are_accepted(self):
        for algorithm in ("sliding-window", "fixed-window", "token-bucket"):
            with self.subTest(algorithm=algorithm):
                config = dict(SAFE_BASE)
                config["algorithm"] = algorithm
                self.assertEqual(lint_rate_limit_config(config), ())

    def test_limit_boundary_100000_is_accepted(self):
        config = dict(SAFE_BASE)
        config["limit"] = 100000
        self.assertEqual(lint_rate_limit_config(config), ())

    def test_window_boundary_one_hour_is_accepted(self):
        config = dict(SAFE_BASE)
        config["windowMs"] = 3600000
        self.assertEqual(lint_rate_limit_config(config), ())

    def test_multiple_findings_are_all_reported(self):
        config = {
            "maxKeys": None,
            "trustedProxies": ["0.0.0.0/0"],
            "ipv6Prefix": False,
            "onStoreError": "allow",
            "limit": 100001,
        }
        found = codes(config)
        for code in (
            "RATECAGE_UNBOUNDED_STORE",
            "RATECAGE_TRUST_ALL_PROXIES",
            "RATECAGE_IPV6_HOST_BUCKET_BYPASS",
            "RATECAGE_FAIL_OPEN_STORE",
            "RATECAGE_EXCESSIVE_WINDOW_OR_LIMIT",
        ):
            self.assertIn(code, found)

    def test_findings_are_frozen(self):
        finding = lint_rate_limit_config({})[0]
        with self.assertRaises(dataclasses.FrozenInstanceError):
            finding.severity = "error"

    def test_finding_serializes_to_expected_keys(self):
        finding = lint_rate_limit_config({})[0].to_dict()
        self.assertEqual(set(finding), {"code", "severity", "path", "message", "recommendation"})

    def test_returned_tuple_is_immutable_container(self):
        findings = lint_rate_limit_config({})
        self.assertIsInstance(findings, tuple)


if __name__ == "__main__":
    unittest.main()
