"""Strict IP parsing, CIDR trust matching, and forwarded-header extraction."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Iterable, List, Optional, Sequence, Tuple, Union

from .errors import RateCageError

CODE_INVALID_INPUT = "ERR_RATECAGE_INVALID_INPUT"
CODE_INVALID_OPTIONS = "ERR_RATECAGE_INVALID_OPTIONS"
CODE_INVALID_IP = "ERR_RATECAGE_INVALID_IP"
CODE_INVALID_CIDR = "ERR_RATECAGE_INVALID_CIDR"

DEFAULT_MAX_FORWARDED_HOPS = 16
DEFAULT_MAX_FORWARDED_HEADER_BYTES = 2048
DEFAULT_IPV6_PREFIX = 64
MAX_TRUSTED_PROXIES = 256
MAX_FORWARDED_HOPS_LIMIT = 128
MAX_FORWARDED_BYTES_LIMIT = 16384

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_DIGITS_RE = re.compile(r"^[0-9]+$")
_IPV4_PART_RE = re.compile(r"^(0|[1-9][0-9]{0,2})$")
_HEADER_PARAM_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9!#$%&'*+.^_`|~-]*$")
_UNSET = object()


@dataclass(frozen=True)
class ParsedIP:
    family: int
    source_family: int
    bits: int
    value: int
    canonical: str
    ipv4_mapped: bool = False


@dataclass(frozen=True)
class ParsedCIDR:
    family: int
    bits: int
    prefix: int
    network: str
    network_value: int
    input: str


def _fail(code: str, reason: str, *, field: Optional[str] = None) -> None:
    raise RateCageError(code, reason, field=field)


def _invalid_ip(reason: str = "IP address must be a strict dotted IPv4 or IPv6 address") -> None:
    _fail(CODE_INVALID_IP, reason)


def _invalid_cidr(reason: str) -> None:
    _fail(CODE_INVALID_CIDR, reason)


def _invalid_options(reason: str, field: str) -> None:
    _fail(CODE_INVALID_OPTIONS, reason, field=field)


def _has_control_chars(value: str) -> bool:
    return bool(_CONTROL_CHARS_RE.search(value))


def _utf8_len(value: str) -> Optional[int]:
    try:
        return len(value.encode("utf-8"))
    except UnicodeEncodeError:
        return None


def _strip_header_spaces(value: str) -> str:
    return value.strip(" ")


def _parse_ipv4_strict(text: str) -> Optional[ParsedIP]:
    if len(text) > 15:
        return None
    parts = text.split(".")
    if len(parts) != 4:
        return None
    octets: List[int] = []
    value = 0
    for part in parts:
        if not _IPV4_PART_RE.match(part):
            return None
        number = int(part, 10)
        if number < 0 or number > 255:
            return None
        octets.append(number)
        value = (value << 8) | number
    return ParsedIP(
        family=4,
        source_family=4,
        bits=32,
        value=value,
        canonical=".".join(str(part) for part in octets),
        ipv4_mapped=False,
    )


def _reject_noncanonical_ipv4_tail(text: str) -> bool:
    if "." not in text:
        return False
    tail = text.rsplit(":", 1)[-1]
    if "." not in tail:
        return False
    return _parse_ipv4_strict(tail) is None


def _ipv6_text_from_packed(packed: bytes) -> str:
    if len(packed) != 16:
        raise ValueError("packed IPv6 representation must contain 16 bytes")
    groups = [int.from_bytes(packed[index : index + 2], "big") for index in range(0, 16, 2)]
    best_start = -1
    best_length = 0
    current_start = -1
    current_length = 0
    for index, group in enumerate(groups):
        if group == 0:
            if current_start == -1:
                current_start = index
                current_length = 1
            else:
                current_length += 1
            if current_length > best_length:
                best_start = current_start
                best_length = current_length
        else:
            current_start = -1
            current_length = 0
    if best_length < 2:
        return ":".join(format(group, "x") for group in groups)
    end = best_start + best_length
    left = ":".join(format(group, "x") for group in groups[:best_start])
    right = ":".join(format(group, "x") for group in groups[end:])
    if not left and not right:
        return "::"
    if not left:
        return "::" + right
    if not right:
        return left + "::"
    return left + "::" + right


def _parse_ipv6_strict(text: str) -> Optional[Tuple[int, str, bool]]:
    if len(text) > 45 or "%" in text or "[" in text or "]" in text:
        return None
    if _reject_noncanonical_ipv4_tail(text):
        return None
    try:
        parsed = ipaddress.IPv6Address(text)
    except (ipaddress.AddressValueError, ValueError):
        return None
    mapped = parsed.ipv4_mapped
    if mapped is not None:
        return int(mapped), str(mapped), True
    return int(parsed), _ipv6_text_from_packed(parsed.packed), False


def parse_ip_strict(value: object) -> ParsedIP:
    """Parse a strict IP address and normalize IPv4-mapped IPv6 input.

    Obfuscated IPv4 forms, IPv6 zone identifiers, brackets, whitespace, and
    control characters are rejected instead of being interpreted leniently.
    """

    if not isinstance(value, str):
        _invalid_ip()
    if not value or len(value) > 45 or value.strip() != value or _has_control_chars(value):
        _invalid_ip()
    ipv4 = _parse_ipv4_strict(value)
    if ipv4 is not None:
        return ipv4
    ipv6 = _parse_ipv6_strict(value)
    if ipv6 is None:
        _invalid_ip()
    number, canonical, mapped = ipv6
    if mapped:
        return ParsedIP(
            family=4,
            source_family=6,
            bits=32,
            value=number,
            canonical=canonical,
            ipv4_mapped=True,
        )
    return ParsedIP(
        family=6,
        source_family=6,
        bits=128,
        value=number,
        canonical=canonical,
        ipv4_mapped=False,
    )


def _mask(bits: int, prefix: int) -> int:
    if prefix == 0:
        return 0
    return ((1 << prefix) - 1) << (bits - prefix)


def _ipv4_text(value: int) -> str:
    return ".".join(str((value >> shift) & 0xFF) for shift in (24, 16, 8, 0))


def _ipv6_text(value: int) -> str:
    return _ipv6_text_from_packed(ipaddress.IPv6Address(value).packed)


def _read_ipv6_prefix(value: object, fallback: Union[int, bool], field: str = "ipv6_prefix") -> Union[int, bool]:
    if value is _UNSET:
        return fallback
    if value is False or value is None:
        return False
    if type(value) is not int or value < 0 or value > 128:
        _invalid_options(field + " must be false or an integer from 0 through 128", field)
    return int(value)


def _bucket_ipv6(parsed: ParsedIP, prefix: Union[int, bool]) -> str:
    if parsed.family != 6 or prefix is False or prefix == 128:
        return parsed.canonical
    network = parsed.value & _mask(128, int(prefix))
    return _ipv6_text(network)


def normalize_ip(ip: object, ipv6_prefix: object = _UNSET) -> str:
    """Return a canonical client identity, optionally bucketing IPv6 by prefix."""

    prefix = _read_ipv6_prefix(ipv6_prefix, False)
    parsed = parse_ip_strict(ip)
    if parsed.family == 4:
        return parsed.canonical
    return _bucket_ipv6(parsed, prefix)


def parse_cidr(cidr: object) -> ParsedCIDR:
    """Parse a strict IP or CIDR range into a frozen normalized value."""

    if not isinstance(cidr, str) or not cidr or len(cidr) > 60:
        _invalid_cidr("CIDR must be a non-empty string")
    if _has_control_chars(cidr) or cidr.strip() != cidr or any(char.isspace() for char in cidr):
        _invalid_cidr("CIDR must not contain whitespace or control characters")
    if cidr.count("/") > 1:
        _invalid_cidr("CIDR must contain at most one slash")
    slash_index = cidr.find("/")
    address_text = cidr if slash_index == -1 else cidr[:slash_index]
    prefix_text = "" if slash_index == -1 else cidr[slash_index + 1 :]
    if not address_text:
        _invalid_cidr("CIDR address is missing")
    try:
        parsed = parse_ip_strict(address_text)
    except RateCageError:
        _invalid_cidr("CIDR address must be a strict IP address")

    if slash_index == -1:
        prefix = 32 if parsed.family == 4 else 128
    else:
        if not _DIGITS_RE.match(prefix_text) or (len(prefix_text) > 1 and prefix_text.startswith("0")):
            _invalid_cidr("CIDR prefix must be a canonical decimal integer")
        prefix = int(prefix_text, 10)
        max_prefix = 128 if parsed.ipv4_mapped else parsed.bits
        if prefix < 0 or prefix > max_prefix:
            _invalid_cidr("CIDR prefix is outside the address length")
        if parsed.ipv4_mapped:
            if prefix < 96:
                _invalid_cidr("IPv4-mapped IPv6 CIDR prefixes must be at least 96")
            prefix -= 96

    bits = 32 if parsed.family == 4 else 128
    network_value = parsed.value & _mask(bits, prefix)
    network = _ipv4_text(network_value) if parsed.family == 4 else _ipv6_text(network_value)
    return ParsedCIDR(
        family=parsed.family,
        bits=bits,
        prefix=prefix,
        network=network,
        network_value=network_value,
        input=cidr,
    )


def _copy_cidr(value: object) -> ParsedCIDR:
    if isinstance(value, str):
        parsed = parse_cidr(value)
        return ParsedCIDR(parsed.family, parsed.bits, parsed.prefix, parsed.network, parsed.network_value, parsed.input)
    required = ("family", "bits", "prefix", "network_value")
    if not all(hasattr(value, key) for key in required):
        _invalid_cidr("parsed CIDR object is incomplete")
    family = getattr(value, "family")
    bits = getattr(value, "bits")
    prefix = getattr(value, "prefix")
    network_value = getattr(value, "network_value")
    if family not in (4, 6) or type(bits) is not int or type(prefix) is not int or type(network_value) is not int:
        _invalid_cidr("parsed CIDR object has invalid fields")
    expected_bits = 32 if family == 4 else 128
    if bits != expected_bits or prefix < 0 or prefix > bits or network_value < 0 or network_value >= (1 << bits):
        _invalid_cidr("parsed CIDR object fields are outside their valid ranges")
    network = getattr(value, "network", _ipv4_text(network_value) if family == 4 else _ipv6_text(network_value))
    input_text = getattr(value, "input", network + "/" + str(prefix))
    return ParsedCIDR(family, bits, prefix, network, network_value, input_text)


def parse_cidr_object(value: object) -> ParsedCIDR:
    return _copy_cidr(value)


def _ip_parsed_in_cidr(parsed_ip: ParsedIP, parsed_cidr: ParsedCIDR) -> bool:
    if parsed_ip.family != parsed_cidr.family:
        return False
    if parsed_cidr.prefix == 0:
        return True
    shift = parsed_cidr.bits - parsed_cidr.prefix
    return (parsed_ip.value >> shift) == (parsed_cidr.network_value >> shift)


def ip_in_cidr(ip: object, cidr: object) -> bool:
    """Return whether a strict IP is inside a strict CIDR range."""

    parsed_ip = parse_ip_strict(ip)
    parsed_cidr = parse_cidr_object(cidr)
    return _ip_parsed_in_cidr(parsed_ip, parsed_cidr)


def prepare_trusted_proxies(value: object = _UNSET) -> Tuple[ParsedCIDR, ...]:
    """Validate and freeze trusted proxy configuration into an immutable snapshot."""

    if value is _UNSET:
        return ()
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        _invalid_options("trusted_proxies must be a list or tuple", "trusted_proxies")
    if len(value) > MAX_TRUSTED_PROXIES:
        _invalid_options("trusted_proxies is too large", "trusted_proxies")
    output: List[ParsedCIDR] = []
    for entry in value:
        try:
            output.append(_copy_cidr(entry))
        except RateCageError as exc:
            if exc.code == CODE_INVALID_CIDR:
                _invalid_options("trusted_proxies entries must be strict IP or CIDR values", "trusted_proxies")
            raise
    return tuple(output)


def _integer_option(value: object, fallback: int, minimum: int, maximum: int, field: str) -> int:
    if value is _UNSET:
        return fallback
    if type(value) is not int or value < minimum or value > maximum:
        _invalid_options(field + " must be an integer in range", field)
    return int(value)


def validate_forwarding_options(
    trusted_proxies: object = _UNSET,
    max_forwarded_hops: object = _UNSET,
    max_forwarded_header_bytes: object = _UNSET,
    ipv6_prefix: object = _UNSET,
) -> Tuple[Tuple[ParsedCIDR, ...], int, int, Union[int, bool]]:
    trusted = prepare_trusted_proxies(trusted_proxies)
    hops = _integer_option(max_forwarded_hops, DEFAULT_MAX_FORWARDED_HOPS, 1, MAX_FORWARDED_HOPS_LIMIT, "max_forwarded_hops")
    byte_cap = _integer_option(
        max_forwarded_header_bytes,
        DEFAULT_MAX_FORWARDED_HEADER_BYTES,
        64,
        MAX_FORWARDED_BYTES_LIMIT,
        "max_forwarded_header_bytes",
    )
    prefix = _read_ipv6_prefix(ipv6_prefix, DEFAULT_IPV6_PREFIX)
    return trusted, hops, byte_cap, prefix


def _strip_optional_brackets(token: str) -> Optional[str]:
    if token.startswith("["):
        if not token.endswith("]") or len(token) < 3:
            return None
        inner = token[1:-1]
        if "[" in inner or "]" in inner or ":" not in inner:
            return None
        return inner
    if "[" in token or "]" in token:
        return None
    return token


def _parse_x_forwarded_for(header: object, max_bytes: int) -> Optional[List[ParsedIP]]:
    if not isinstance(header, str):
        return None
    header_len = _utf8_len(header)
    if not header or header_len is None or header_len > max_bytes or _has_control_chars(header):
        return None
    tokens: List[ParsedIP] = []
    for raw_token in header.split(","):
        trimmed = _strip_header_spaces(raw_token)
        if not trimmed:
            return None
        unbracketed = _strip_optional_brackets(trimmed)
        if unbracketed is None:
            return None
        try:
            tokens.append(parse_ip_strict(unbracketed))
        except RateCageError:
            return None
    return tokens


def _split_outside_quotes(value: str, delimiter: str) -> Optional[List[str]]:
    parts: List[str] = []
    current: List[str] = []
    quoted = False
    escaped = False
    for character in value:
        if escaped:
            current.append(character)
            escaped = False
            continue
        if quoted and character == "\\":
            escaped = True
            current.append(character)
            continue
        if character == '"':
            quoted = not quoted
            current.append(character)
            continue
        if not quoted and character == delimiter:
            parts.append("".join(current))
            current = []
            continue
        current.append(character)
    if quoted or escaped:
        return None
    parts.append("".join(current))
    return parts


def _unquote_forwarded_value(value: str) -> Optional[str]:
    if not value.startswith('"'):
        return value
    if len(value) < 2 or not value.endswith('"'):
        return None
    inner = value[1:-1]
    output: List[str] = []
    escaped = False
    for character in inner:
        if escaped:
            if character not in ('"', "\\"):
                return None
            output.append(character)
            escaped = False
        elif character == "\\":
            escaped = True
        else:
            if character == '"':
                return None
            output.append(character)
    if escaped:
        return None
    return "".join(output)


def _strip_forwarded_port(token: str) -> Optional[str]:
    if token.startswith("["):
        close_index = token.find("]")
        if close_index == -1:
            return None
        address = token[1:close_index]
        rest = token[close_index + 1 :]
        if rest == "":
            return address
        if not rest.startswith(":"):
            return None
        port_text = rest[1:]
        if not _DIGITS_RE.match(port_text):
            return None
        port = int(port_text, 10)
        if port < 0 or port > 65535:
            return None
        return address
    if token.count(":") == 1 and "." in token:
        address, port_text = token.rsplit(":", 1)
        if not _DIGITS_RE.match(port_text):
            return None
        port = int(port_text, 10)
        if port < 0 or port > 65535:
            return None
        return address
    return token


def _parse_forwarded_element(element: str) -> Optional[ParsedIP]:
    parameters = _split_outside_quotes(element, ";")
    if parameters is None:
        return None
    found: Optional[ParsedIP] = None
    for parameter in parameters:
        trimmed = _strip_header_spaces(parameter)
        if not trimmed:
            return None
        equals_index = trimmed.find("=")
        if equals_index <= 0:
            return None
        name = _strip_header_spaces(trimmed[:equals_index]).lower()
        value = _strip_header_spaces(trimmed[equals_index + 1 :])
        if not _HEADER_PARAM_NAME_RE.match(name) or not value:
            return None
        if name != "for":
            continue
        if found is not None:
            return None
        unquoted = _unquote_forwarded_value(value)
        if unquoted is None or _has_control_chars(unquoted):
            return None
        without_port = _strip_forwarded_port(unquoted)
        if without_port is None:
            return None
        try:
            found = parse_ip_strict(without_port)
        except RateCageError:
            return None
    return found


def _parse_forwarded(header: object, max_bytes: int) -> Optional[List[ParsedIP]]:
    if not isinstance(header, str):
        return None
    header_len = _utf8_len(header)
    if not header or header_len is None or header_len > max_bytes or _has_control_chars(header):
        return None
    elements = _split_outside_quotes(header, ",")
    if elements is None:
        return None
    tokens: List[ParsedIP] = []
    for element in elements:
        parsed = _parse_forwarded_element(element)
        if parsed is None:
            return None
        tokens.append(parsed)
    return tokens


def _in_any_cidr(parsed_ip: ParsedIP, cidrs: Iterable[ParsedCIDR]) -> bool:
    return any(_ip_parsed_in_cidr(parsed_ip, cidr) for cidr in cidrs)


def extract_client_ip(
    socket_ip: object,
    x_forwarded_for: object = _UNSET,
    *,
    forwarded: object = _UNSET,
    trusted_proxies: object = _UNSET,
    max_forwarded_hops: object = _UNSET,
    max_forwarded_header_bytes: object = _UNSET,
    ipv6_prefix: object = _UNSET,
) -> str:
    """Extract a spoof-resistant client IP identity.

    Forwarding headers are ignored unless the socket peer is inside an explicit
    trusted proxy IP or CIDR snapshot. X-Forwarded-For takes precedence when it
    is present, and malformed X-Forwarded-For input fails closed to the socket
    rather than falling back to attacker-controlled Forwarded input.
    """

    if not isinstance(socket_ip, str):
        _fail(CODE_INVALID_INPUT, "socket_ip must be a string")
    socket_parsed = parse_ip_strict(socket_ip)
    trusted, max_hops, max_bytes, prefix = validate_forwarding_options(
        trusted_proxies,
        max_forwarded_hops,
        max_forwarded_header_bytes,
        ipv6_prefix,
    )

    def finish(parsed: ParsedIP) -> str:
        if parsed.family == 4:
            return parsed.canonical
        return _bucket_ipv6(parsed, prefix)

    socket_result = finish(socket_parsed)
    if not trusted or not _in_any_cidr(socket_parsed, trusted):
        return socket_result

    if x_forwarded_for is not _UNSET:
        tokens = _parse_x_forwarded_for(x_forwarded_for, max_bytes)
    else:
        tokens = _parse_forwarded(forwarded, max_bytes)
    if tokens is None or not tokens:
        return socket_result
    if len(tokens) > max_hops:
        tokens = tokens[-max_hops:]

    selected: Optional[ParsedIP] = None
    for candidate in reversed(tokens):
        if _in_any_cidr(candidate, trusted):
            continue
        selected = candidate
        break
    if selected is None:
        selected = tokens[0]
    return finish(selected)


def forwarding_input_absent() -> object:
    """Return the internal absent sentinel used by middleware adapters."""

    return _UNSET


__all__ = [
    "DEFAULT_IPV6_PREFIX",
    "DEFAULT_MAX_FORWARDED_HEADER_BYTES",
    "DEFAULT_MAX_FORWARDED_HOPS",
    "ParsedCIDR",
    "ParsedIP",
    "extract_client_ip",
    "forwarding_input_absent",
    "ip_in_cidr",
    "normalize_ip",
    "parse_cidr",
    "parse_cidr_object",
    "parse_ip_strict",
    "prepare_trusted_proxies",
    "validate_forwarding_options",
]
