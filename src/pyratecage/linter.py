"""Static auditor for unsafe rate-limiter deployment configuration."""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Tuple

from .ip import parse_cidr

MAX_CONFIG_BYTES = 1048576
MAX_JSON_NESTING_DEPTH = 100
MAX_KEYS_LIMIT = 1000000


@dataclass(frozen=True)
class LintFinding:
    code: str
    severity: str
    path: str
    message: str
    recommendation: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "code": self.code,
            "severity": self.severity,
            "path": self.path,
            "message": self.message,
            "recommendation": self.recommendation,
        }


def _object_without_duplicates(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    output: Dict[str, Any] = {}
    for key, value in pairs:
        if key in output:
            raise ValueError("duplicate JSON object key")
        output[key] = value
    return output


def _reject_json_constant(value: str) -> None:
    raise ValueError("non-standard JSON constant " + value)


def json_nesting_exceeded(text: str, maximum: int = MAX_JSON_NESTING_DEPTH) -> bool:
    depth = 0
    in_string = False
    escaped = False
    for character in text:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
            continue
        if character == '"':
            in_string = True
        elif character in "[{":
            depth += 1
            if depth > maximum:
                return True
        elif character in "]}":
            depth = max(0, depth - 1)
    return False


def _load_input(input_value: object) -> Tuple[Optional[object], Optional[str]]:
    if isinstance(input_value, str):
        try:
            encoded_length = len(input_value.encode("utf-8"))
        except UnicodeEncodeError:
            return None, "configuration is not valid UTF-8 JSON text"
        if encoded_length > MAX_CONFIG_BYTES:
            return None, "configuration JSON is too large"
        if json_nesting_exceeded(input_value):
            return None, "configuration JSON nesting is too deep"
        try:
            return (
                json.loads(
                    input_value,
                    object_pairs_hook=_object_without_duplicates,
                    parse_constant=_reject_json_constant,
                ),
                None,
            )
        except (json.JSONDecodeError, ValueError, RecursionError):
            return None, "configuration is not valid JSON"
    return input_value, None


def _first_present(config: Mapping[str, object], names: Tuple[str, ...]) -> Tuple[bool, object, str]:
    for name in names:
        if name in config:
            return True, config[name], name
    return False, None, names[0]


def _is_number(value: object) -> bool:
    return type(value) is not bool and isinstance(value, (int, float)) and math.isfinite(float(value))


def lint_rate_limit_config(input_value: object) -> Tuple[LintFinding, ...]:
    """Audit a mapping or strict JSON document for dangerous rate-limit settings."""

    findings: List[LintFinding] = []

    def add(code: str, severity: str, path: str, message: str, recommendation: str) -> None:
        findings.append(LintFinding(code, severity, path, message, recommendation))

    config, parse_error = _load_input(input_value)
    if parse_error is not None:
        add(
            "RATECAGE_INVALID_JSON",
            "error",
            "$",
            parse_error,
            "Provide a valid JSON object.",
        )
        return tuple(findings)
    if not isinstance(config, Mapping) or isinstance(config, (list, tuple)):
        add(
            "RATECAGE_INVALID_CONFIG",
            "error",
            "$",
            "Configuration must be an object.",
            "Use a JSON object with rate limiter fields.",
        )
        return tuple(findings)

    store_value = config.get("store")
    store = store_value if isinstance(store_value, Mapping) else None

    cap_entries = []
    for cap_name in ("maxKeys", "max_keys"):
        if cap_name in config:
            cap_entries.append(("$." + cap_name, config[cap_name]))
    if store is not None:
        for cap_name in ("maxKeys", "max_keys"):
            if cap_name in store:
                cap_entries.append(("$.store." + cap_name, store[cap_name]))
    if not cap_entries:
        add(
            "RATECAGE_MISSING_KEY_CAP",
            "warning",
            "$.maxKeys",
            "No explicit maximum key count is configured.",
            "Set maxKeys to a positive bounded integer such as 50000.",
        )
    else:
        for path, max_keys in cap_entries:
            if max_keys is None or type(max_keys) is bool or not isinstance(max_keys, (int, float)) or not math.isfinite(float(max_keys)) or float(max_keys) < 1:
                add(
                    "RATECAGE_UNBOUNDED_STORE",
                    "error",
                    path,
                    "The key store is configured without a real size bound.",
                    "Use a positive finite maxKeys value so rotating IPs cannot exhaust memory.",
                )
            elif type(max_keys) is not int or max_keys > MAX_KEYS_LIMIT:
                add(
                    "RATECAGE_UNBOUNDED_STORE",
                    "error",
                    path,
                    "The configured key cap is not a practical bounded integer.",
                    "Use an integer no larger than 1000000.",
                )

    trust_names = tuple(name for name in ("trustedProxies", "trusted_proxies", "trustProxies", "trust_proxies") if name in config)
    for trusted_name in trust_names:
        trusted = config[trusted_name]
        trusts_all = trusted is True or trusted == "*" or trusted == "all"
        if isinstance(trusted, (list, tuple)):
            for index, entry in enumerate(trusted):
                if entry == "*" or entry == "all":
                    trusts_all = True
                    continue
                if not isinstance(entry, str):
                    add(
                        "RATECAGE_INVALID_TRUSTED_PROXY",
                        "error",
                        "$." + trusted_name + "[" + str(index) + "]",
                        "A trusted proxy entry is not a string.",
                        "Use exact IPs or strict CIDR ranges only.",
                    )
                    continue
                try:
                    cidr = parse_cidr(entry)
                    if cidr.prefix == 0:
                        trusts_all = True
                except Exception:
                    add(
                        "RATECAGE_INVALID_TRUSTED_PROXY",
                        "error",
                        "$." + trusted_name + "[" + str(index) + "]",
                        "A trusted proxy entry is not a valid strict IP or CIDR.",
                        "Use strict dotted IPv4 or canonical IPv6 CIDR notation.",
                    )
        elif not trusts_all:
            add(
                "RATECAGE_INVALID_TRUSTED_PROXY",
                "error",
                "$." + trusted_name,
                "trustedProxies must be an array of strict IPs or CIDRs.",
                'Use an array such as ["10.0.0.0/8"] or omit the field.',
            )
        if trusts_all:
            add(
                "RATECAGE_TRUST_ALL_PROXIES",
                "error",
                "$." + trusted_name,
                "Configuration trusts every proxy, which makes forwarded headers attacker controlled.",
                "Trust only the exact IPs or CIDRs of reverse proxies you operate.",
            )

    for prefix_name in ("ipv6Prefix", "ipv6_prefix"):
        if prefix_name not in config:
            continue
        prefix = config[prefix_name]
        if prefix is False or prefix is None or (_is_number(prefix) and float(prefix) >= 128) or prefix == "128":
            add(
                "RATECAGE_IPV6_HOST_BUCKET_BYPASS",
                "error",
                "$." + prefix_name,
                "IPv6 host bucketing effectively gives every rotated interface identifier its own bucket.",
                "Use the default /64 bucketing or another prefix no narrower than the customer network allocation.",
            )

    fail_open = (
        config.get("onStoreError") == "allow"
        or config.get("on_store_error") == "allow"
        or config.get("failOpen") is True
        or config.get("fail_open") is True
        or (
            store is not None
            and (
                store.get("onStoreError") == "allow"
                or store.get("on_store_error") == "allow"
                or store.get("failOpen") is True
                or store.get("fail_open") is True
            )
        )
    )
    if fail_open:
        add(
            "RATECAGE_FAIL_OPEN_STORE",
            "error",
            "$.onStoreError",
            "A store outage would allow requests instead of failing closed.",
            "Use deny unless a documented availability review accepts fail-open behavior.",
        )

    limit_values = [config[name] for name in ("limit",) if name in config and _is_number(config[name])]
    limit = max((float(value) for value in limit_values), default=None)
    window_values = []
    for window_name, multiplier in (("windowMs", 1.0), ("window_ms", 1.0), ("windowSeconds", 1000.0), ("window_seconds", 1000.0)):
        if window_name in config and _is_number(config[window_name]):
            window_values.append(float(config[window_name]) * multiplier)
    window_ms: Optional[float] = max(window_values) if window_values else None
    excessive_limit = limit is not None and float(limit) > 100000.0
    excessive_window = window_ms is not None and window_ms > 3600000.0
    if excessive_limit or excessive_window:
        add(
            "RATECAGE_EXCESSIVE_WINDOW_OR_LIMIT",
            "warning",
            "$.limit" if excessive_limit else "$.windowMs",
            "The configured limit or window is large enough to weaken brute-force protection.",
            "Prefer smaller windows and limits, then enforce longer-term controls at a second layer.",
        )

    algorithm = config.get("algorithm")
    if "algorithm" in config and algorithm not in ("sliding-window", "fixed-window", "token-bucket"):
        add(
            "RATECAGE_UNKNOWN_ALGORITHM",
            "error",
            "$.algorithm",
            "The configured algorithm is not recognized.",
            "Use sliding-window, fixed-window, or token-bucket.",
        )

    if "cost" in config:
        cost = config["cost"]
        if type(cost) is not int or cost < 1 or cost > 1000000:
            add(
                "RATECAGE_INVALID_COST",
                "error",
                "$.cost",
                "Cost must be a positive integer within the supported bound.",
                "Use an integer cost from 1 through 1000000.",
            )

    return tuple(findings)


__all__ = ["LintFinding", "MAX_CONFIG_BYTES", "lint_rate_limit_config"]
