"""Command-line configuration auditor and client-IP extraction checker."""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
import unicodedata
from collections.abc import Mapping
from typing import Optional, Sequence

from .errors import RateCageError
from .ip import extract_client_ip, ip_in_cidr, prepare_trusted_proxies
from .linter import MAX_CONFIG_BYTES, json_nesting_exceeded, lint_rate_limit_config

_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")


def neutralize_text(value: object) -> str:
    """Remove terminal control sequences, controls, and bidi controls."""

    text = str(value)
    text = _OSC_RE.sub("", text)
    text = _CSI_RE.sub("", text)
    output = []
    for char in text:
        code = ord(char)
        category = unicodedata.category(char)
        if 32 <= code != 127 and not category.startswith("C") and category not in {"Zl", "Zp"}:
            output.append(char)
        else:
            output.append("?")
    return "".join(output)


def _out(text: str) -> None:
    sys.stdout.write(neutralize_text(text) + "\n")


def _err(text: str) -> None:
    sys.stderr.write(neutralize_text(text) + "\n")


class ConfigReadError(Exception):
    pass


class NeutralizingArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        self.exit(2, neutralize_text(self.prog + ": error: " + message) + "\n")


def _object_without_duplicates(pairs):
    output = {}
    for key, value in pairs:
        if key in output:
            raise ValueError("duplicate JSON object key")
        output[key] = value
    return output


def _reject_json_constant(value):
    raise ValueError("non-standard JSON constant " + value)


def read_config_file(path: str) -> Mapping:
    """Read a bounded strict JSON object without following symlinks."""

    try:
        path_info = os.lstat(path)
    except (OSError, ValueError) as exc:
        raise ConfigReadError("cannot inspect config safely") from exc
    if stat.S_ISLNK(path_info.st_mode):
        raise ConfigReadError("config path must not be a symlink")

    flags = os.O_RDONLY
    has_nofollow = hasattr(os, "O_NOFOLLOW")
    if has_nofollow:
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    try:
        fd = os.open(path, flags)
    except (OSError, ValueError) as exc:
        raise ConfigReadError("cannot open config safely") from exc
    try:
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise ConfigReadError("config path is not a regular file")
            if not has_nofollow:
                opened_path_info = os.lstat(path)
                if stat.S_ISLNK(opened_path_info.st_mode) or (opened_path_info.st_dev, opened_path_info.st_ino) != (info.st_dev, info.st_ino):
                    raise ConfigReadError("config path must not be a symlink")
            if info.st_size > MAX_CONFIG_BYTES:
                raise ConfigReadError("config file exceeds the 1048576 byte cap")
            chunks = []
            total = 0
            while total <= MAX_CONFIG_BYTES:
                chunk = os.read(fd, min(65536, MAX_CONFIG_BYTES + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            if total > MAX_CONFIG_BYTES:
                raise ConfigReadError("config file exceeds the 1048576 byte cap")
            raw = b"".join(chunks)
        except ConfigReadError:
            raise
        except (OSError, ValueError) as exc:
            raise ConfigReadError("cannot read config safely") from exc
    finally:
        os.close(fd)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigReadError("config file is not valid UTF-8") from exc
    if json_nesting_exceeded(text):
        raise ConfigReadError("config file JSON nesting is too deep")
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_object_without_duplicates,
            parse_constant=_reject_json_constant,
        )
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise ConfigReadError("config file is not valid strict JSON") from exc
    if not isinstance(parsed, Mapping):
        raise ConfigReadError("config JSON top level must be an object")
    return parsed


def _print_findings(findings) -> None:
    if not findings:
        _out("no findings")
        return
    for finding in findings:
        _out("[" + finding.severity + "] " + finding.code + " at " + finding.path)
        _out("  " + finding.message)
        _out("  fix: " + finding.recommendation)


def _parse_trust(value: Optional[str]):
    if value is None:
        return ()
    entries = value.split(",")
    if not entries or any(not entry for entry in entries):
        raise ValueError("trust list entries must be non-empty")
    return prepare_trusted_proxies(entries)


def _parse_prefix(value: str):
    if value.lower() in ("false", "off", "none"):
        return False
    if not re.match(r"^(0|[1-9][0-9]{0,2})$", value):
        raise argparse.ArgumentTypeError("ipv6 prefix must be an integer from 0 through 128")
    prefix = int(value, 10)
    if prefix < 0 or prefix > 128:
        raise argparse.ArgumentTypeError("ipv6 prefix must be an integer from 0 through 128")
    return prefix


def build_parser() -> argparse.ArgumentParser:
    parser = NeutralizingArgumentParser(
        prog="pyratecage",
        description="Audit rate-limit configuration and verify client-IP extraction.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    lint = subparsers.add_parser("lint-config", help="audit a rate-limit JSON configuration")
    lint.add_argument("--config", required=True, help="path to a strict JSON configuration file")
    lint.add_argument("--json", action="store_true", help="emit machine-readable JSON")

    check = subparsers.add_parser("check-ip", help="evaluate client-IP extraction for one request")
    check.add_argument("--socket", required=True, help="actual socket peer IP address")
    check.add_argument("--xff", default=None, help="X-Forwarded-For header value")
    check.add_argument("--forwarded", default=None, help="RFC 7239 Forwarded header value")
    check.add_argument("--trust", default=None, help="comma-separated trusted proxy IP or CIDR list")
    check.add_argument("--ipv6-prefix", type=_parse_prefix, default=64, help="IPv6 bucketing prefix, or false")
    check.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    return parser


def _run_lint_config(args: argparse.Namespace) -> int:
    try:
        config = read_config_file(args.config)
    except ConfigReadError as exc:
        _err("error: " + str(exc))
        return 2
    findings = lint_rate_limit_config(config)
    if args.json:
        _out(json.dumps({"findings": [finding.to_dict() for finding in findings]}, sort_keys=True, separators=(",", ":")))
    else:
        _print_findings(findings)
    return 1 if findings else 0


def _run_check_ip(args: argparse.Namespace) -> int:
    try:
        trusted = _parse_trust(args.trust)
    except (RateCageError, ValueError) as exc:
        message = exc.reason if isinstance(exc, RateCageError) else str(exc)
        _err("error: invalid trusted proxy list: " + message)
        return 2

    header_kwargs = {}
    if args.xff is not None:
        header_kwargs["x_forwarded_for"] = args.xff
    if args.forwarded is not None:
        header_kwargs["forwarded"] = args.forwarded
    try:
        client_ip = extract_client_ip(
            args.socket,
            trusted_proxies=trusted,
            ipv6_prefix=args.ipv6_prefix,
            **header_kwargs,
        )
        socket_trusted = any(ip_in_cidr(args.socket, cidr) for cidr in trusted)
    except RateCageError as exc:
        _err("error: " + exc.code + ": " + exc.reason)
        return 2

    result = {
        "client_ip": client_ip,
        "socket_ip": args.socket,
        "socket_trusted": socket_trusted,
        "trusted_proxies": [cidr.input for cidr in trusted],
        "ipv6_prefix": args.ipv6_prefix,
        "forwarded_headers_ignored": not socket_trusted,
    }
    if args.json:
        _out(json.dumps(result, sort_keys=True, separators=(",", ":")))
    else:
        _out("client_ip: " + client_ip)
        _out("socket_ip: " + args.socket)
        _out("socket_trusted: " + ("yes" if socket_trusted else "no"))
        _out("forwarded_headers_ignored: " + ("yes" if result["forwarded_headers_ignored"] else "no"))
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "lint-config":
        return _run_lint_config(args)
    if args.command == "check-ip":
        return _run_check_ip(args)
    return 2


__all__ = [
    "ConfigReadError",
    "build_parser",
    "main",
    "neutralize_text",
    "read_config_file",
]
