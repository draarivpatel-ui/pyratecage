"""CLI exit-code, secure-file, JSON, and terminal-neutralization tests."""

from __future__ import annotations

import io
import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from pyratecage.cli import main, neutralize_text, read_config_file


def invoke(argv):
    stdout = io.StringIO()
    stderr = io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        try:
            code = main(argv)
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 2
    return code, stdout.getvalue(), stderr.getvalue()


class CliFileCase(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory(prefix="pyratecage-cli-test-")
        self.root = Path(self.tempdir.name)

    def tearDown(self):
        self.tempdir.cleanup()

    def write(self, name, content, binary=False):
        path = self.root / name
        if binary:
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
        return str(path)


class TestLintConfigCli(CliFileCase):
    def test_safe_config_exit_zero(self):
        path = self.write("safe.json", '{"maxKeys":50000,"trustedProxies":["10.0.0.0/8"]}')
        code, stdout, stderr = invoke(["lint-config", "--config", path])
        self.assertEqual(code, 0)
        self.assertIn("no findings", stdout)
        self.assertEqual(stderr, "")

    def test_safe_config_json_output(self):
        path = self.write("safe.json", '{"maxKeys":50000}')
        code, stdout, stderr = invoke(["lint-config", "--config", path, "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(stdout), {"findings": []})

    def test_missing_key_cap_exit_one(self):
        path = self.write("config.json", "{}")
        code, stdout, stderr = invoke(["lint-config", "--config", path])
        self.assertEqual(code, 1)
        self.assertIn("RATECAGE_MISSING_KEY_CAP", stdout)

    def test_dangerous_config_exit_one_json(self):
        path = self.write(
            "dangerous.json",
            '{"maxKeys":null,"trustedProxies":["0.0.0.0/0"],"ipv6Prefix":false,"onStoreError":"allow"}',
        )
        code, stdout, stderr = invoke(["lint-config", "--config", path, "--json"])
        self.assertEqual(code, 1)
        found = {item["code"] for item in json.loads(stdout)["findings"]}
        self.assertIn("RATECAGE_UNBOUNDED_STORE", found)
        self.assertIn("RATECAGE_TRUST_ALL_PROXIES", found)
        self.assertIn("RATECAGE_IPV6_HOST_BUCKET_BYPASS", found)
        self.assertIn("RATECAGE_FAIL_OPEN_STORE", found)

    def test_lint_output_never_echoes_secret_config_values(self):
        marker = "unit-test-config-secret-value"
        config = json.dumps({
            "maxKeys": marker,
            "trustedProxies": [marker],
            "algorithm": marker,
            "cost": marker,
            "onStoreError": "allow",
        })
        path = self.write("secret-values.json", config)
        for extra in ([], ["--json"]):
            code, stdout, stderr = invoke(["lint-config", "--config", path] + extra)
            self.assertEqual(code, 1)
            self.assertNotIn(marker, stdout)
            self.assertNotIn(marker, stderr)
        _, stdout, _ = invoke(["lint-config", "--config", path, "--json"])
        payload = json.loads(stdout)
        self.assertGreater(len(payload["findings"]), 0)
        self.assertNotIn(marker, json.dumps(payload, sort_keys=True))

    def test_missing_file_exit_two(self):
        code, stdout, stderr = invoke(["lint-config", "--config", str(self.root / "missing.json")])
        self.assertEqual(code, 2)
        self.assertIn("error:", stderr)

    def test_directory_rejected(self):
        code, stdout, stderr = invoke(["lint-config", "--config", str(self.root)])
        self.assertEqual(code, 2)
        self.assertIn("not a regular file", stderr)

    def test_symlink_rejected(self):
        target = self.write("target.json", '{"maxKeys":50000}')
        link = self.root / "link.json"
        os.symlink(target, str(link))
        code, stdout, stderr = invoke(["lint-config", "--config", str(link)])
        self.assertEqual(code, 2)
        self.assertIn("symlink", stderr)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO support required")
    def test_fifo_rejected(self):
        fifo = self.root / "config.fifo"
        os.mkfifo(str(fifo))
        code, stdout, stderr = invoke(["lint-config", "--config", str(fifo)])
        self.assertEqual(code, 2)
        self.assertIn("not a regular file", stderr)

    def test_dev_null_rejected(self):
        code, stdout, stderr = invoke(["lint-config", "--config", "/dev/null"])
        self.assertEqual(code, 2)
        self.assertIn("not a regular file", stderr)

    def test_oversized_file_rejected(self):
        path = self.write("large.json", " " * (1048576 + 1))
        code, stdout, stderr = invoke(["lint-config", "--config", path])
        self.assertEqual(code, 2)
        self.assertIn("byte cap", stderr)

    def test_invalid_utf8_rejected(self):
        path = self.write("bad.json", b"\xff\xfe\xfa", binary=True)
        code, stdout, stderr = invoke(["lint-config", "--config", path])
        self.assertEqual(code, 2)
        self.assertIn("UTF-8", stderr)

    def test_duplicate_json_key_rejected(self):
        path = self.write("dupe.json", '{"maxKeys":1,"maxKeys":2}')
        code, stdout, stderr = invoke(["lint-config", "--config", path])
        self.assertEqual(code, 2)
        self.assertIn("strict JSON", stderr)

    def test_nonstandard_constant_rejected(self):
        path = self.write("nan.json", '{"maxKeys":NaN}')
        code, stdout, stderr = invoke(["lint-config", "--config", path])
        self.assertEqual(code, 2)

    def test_top_level_array_rejected(self):
        path = self.write("array.json", "[]")
        code, stdout, stderr = invoke(["lint-config", "--config", path])
        self.assertEqual(code, 2)
        self.assertIn("top level", stderr)

    def test_invalid_json_rejected(self):
        path = self.write("bad.json", "{")
        code, stdout, stderr = invoke(["lint-config", "--config", path])
        self.assertEqual(code, 2)

    def test_deep_json_nesting_rejected_without_crash(self):
        depth = 1500
        path = self.write("deep.json", '{"a":' * depth + "0" + "}" * depth)
        code, stdout, stderr = invoke(["lint-config", "--config", path])
        self.assertEqual(code, 2)
        self.assertIn("nesting is too deep", stderr)

    def test_read_config_returns_mapping(self):
        path = self.write("safe.json", '{"maxKeys":50000}')
        parsed = read_config_file(path)
        self.assertEqual(parsed["maxKeys"], 50000)


class TestCheckIpCli(unittest.TestCase):
    def test_default_ignores_xff(self):
        code, stdout, stderr = invoke(["check-ip", "--socket", "203.0.113.10", "--xff", "198.51.100.20"])
        self.assertEqual(code, 0)
        self.assertIn("client_ip: 203.0.113.10", stdout)

    def test_trusted_xff_is_used(self):
        code, stdout, stderr = invoke(
            ["check-ip", "--socket", "10.0.0.8", "--xff", "198.51.100.20", "--trust", "10.0.0.0/8"]
        )
        self.assertEqual(code, 0)
        self.assertIn("client_ip: 198.51.100.20", stdout)
        self.assertIn("socket_trusted: yes", stdout)

    def test_trusted_xff_json(self):
        code, stdout, stderr = invoke(
            ["check-ip", "--socket", "10.0.0.8", "--xff", "198.51.100.20", "--trust", "10.0.0.0/8", "--json"]
        )
        self.assertEqual(code, 0)
        result = json.loads(stdout)
        self.assertEqual(result["client_ip"], "198.51.100.20")
        self.assertTrue(result["socket_trusted"])
        self.assertFalse(result["forwarded_headers_ignored"])

    def test_multiple_trusted_cidrs(self):
        code, stdout, stderr = invoke(
            ["check-ip", "--socket", "192.0.2.8", "--xff", "198.51.100.20", "--trust", "10.0.0.0/8,192.0.2.0/24"]
        )
        self.assertEqual(code, 0)
        self.assertIn("client_ip: 198.51.100.20", stdout)

    def test_malformed_xff_fails_closed(self):
        code, stdout, stderr = invoke(
            ["check-ip", "--socket", "10.0.0.8", "--xff", "bad", "--trust", "10.0.0.0/8", "--json"]
        )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(stdout)["client_ip"], "10.0.0.8")

    def test_xff_blocks_forwarded_fallback(self):
        code, stdout, stderr = invoke(
            [
                "check-ip",
                "--socket",
                "10.0.0.8",
                "--xff",
                "bad",
                "--forwarded",
                "for=198.51.100.20",
                "--trust",
                "10.0.0.0/8",
                "--json",
            ]
        )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(stdout)["client_ip"], "10.0.0.8")

    def test_forwarded_used_without_xff(self):
        code, stdout, stderr = invoke(
            ["check-ip", "--socket", "10.0.0.8", "--forwarded", "for=198.51.100.20", "--trust", "10.0.0.0/8", "--json"]
        )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(stdout)["client_ip"], "198.51.100.20")

    def test_ipv6_default_bucketing(self):
        code, stdout, stderr = invoke(["check-ip", "--socket", "2001:db8:abcd:1234::99", "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(stdout)["client_ip"], "2001:db8:abcd:1234::")

    def test_ipv6_prefix_false(self):
        code, stdout, stderr = invoke(
            ["check-ip", "--socket", "2001:db8:abcd:1234::99", "--ipv6-prefix", "false", "--json"]
        )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(stdout)["client_ip"], "2001:db8:abcd:1234::99")

    def test_ipv6_prefix_48(self):
        code, stdout, stderr = invoke(
            ["check-ip", "--socket", "2001:db8:abcd:1234::99", "--ipv6-prefix", "48", "--json"]
        )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(stdout)["client_ip"], "2001:db8:abcd::")

    def test_invalid_socket_exit_two(self):
        code, stdout, stderr = invoke(["check-ip", "--socket", "0177.0.0.1"])
        self.assertEqual(code, 2)
        self.assertIn("ERR_RATECAGE_INVALID_IP", stderr)

    def test_invalid_trust_cidr_exit_two(self):
        code, stdout, stderr = invoke(["check-ip", "--socket", "10.0.0.8", "--trust", "bad"])
        self.assertEqual(code, 2)

    def test_empty_trust_entry_exit_two(self):
        code, stdout, stderr = invoke(["check-ip", "--socket", "10.0.0.8", "--trust", "10.0.0.0/8,"])
        self.assertEqual(code, 2)

    def test_invalid_ipv6_prefix_exit_two(self):
        code, stdout, stderr = invoke(["check-ip", "--socket", "::1", "--ipv6-prefix", "129"])
        self.assertEqual(code, 2)

    def test_missing_required_socket_exit_two(self):
        code, stdout, stderr = invoke(["check-ip"])
        self.assertEqual(code, 2)

    def test_unknown_command_exit_two(self):
        code, stdout, stderr = invoke(["unknown"])
        self.assertEqual(code, 2)

    def test_argparse_error_output_is_terminal_neutralized(self):
        code, stdout, stderr = invoke(["bad\x1b[31m\u202ecommand"])
        self.assertEqual(code, 2)
        self.assertNotIn("\x1b", stderr)
        self.assertNotIn("\u202e", stderr)


class TestTerminalNeutralization(unittest.TestCase):
    def test_csi_sequences_removed(self):
        self.assertNotIn("\x1b", neutralize_text("safe\x1b[31mred"))

    def test_osc_sequences_removed(self):
        self.assertNotIn("\x1b", neutralize_text("safe\x1b]8;;https://evil.example\x07link"))

    def test_bidi_controls_replaced(self):
        for char in ("\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069"):
            with self.subTest(char=repr(char)):
                self.assertEqual(neutralize_text("a" + char + "b"), "a?b")

    def test_ascii_controls_replaced(self):
        self.assertEqual(neutralize_text("a\x00\x07\x1f\x7fb"), "a????b")

    def test_normal_unicode_text_preserved(self):
        self.assertEqual(neutralize_text("ascii é 雪"), "ascii é 雪")


if __name__ == "__main__":
    unittest.main()
