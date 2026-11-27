"""RFC 4516 LDAP URL parser and SSRF-oriented security firewall."""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List, Mapping, Optional, Tuple

from ._util import (
    assert_string,
    attribute_base_name,
    canonicalize_attribute_name,
    decode_utf8,
    has_control_or_bidi,
    is_hex_digit,
    utf8_bytes_permissive,
    validate_attribute_description,
    validate_attribute_type,
)
from .dn import audit_dn, parse_dn
from .errors import (
    BLOCKING_SEVERITIES,
    FINDING_CODES,
    INPUT_TOO_LARGE,
    INPUT_TYPE,
    URL_SYNTAX,
    URL_UNSAFE,
    LdapCageError,
)
from .filter import audit_filter, parse_filter
from .policy import resolve_policy
from .types import HostInfo, LdapUrlExtension, ParsedLdapUrl, Stats, UrlAuditResult, UrlMetrics, UrlSummary, make_finding

URL_PARSER_LIMIT = 64 * 1024
LDAP_SCHEMES = frozenset(("ldap", "ldaps", "ldapi"))
_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*)://")
_DNS_LABEL_RE = re.compile(r"^[A-Za-z0-9-]+$")
_HEX_PART_RE = re.compile(r"^0x[0-9a-fA-F]+$")
_DECIMAL_RE = re.compile(r"^[0-9]+$")

_METADATA_IPV4 = frozenset((
    0xA9FEA9FE,  # 169.254.169.254
    0xA9FEAA02,  # 169.254.170.2
    0xA9FEAA17,  # 169.254.170.23
    0x64640294,  # 100.100.2.148
    0x646464C8,  # 100.100.100.200
    0xC00000C0,  # 192.0.0.192
))
_METADATA_IPV6 = frozenset((
    ipaddress.IPv6Address("fd00:ec2::23"),
    ipaddress.IPv6Address("fd00:ec2::254"),
))
_NAT64_WELL_KNOWN_PREFIX = ipaddress.IPv6Address("64:ff9b::").packed[:12]
_NAT64_TRANSITION_PREFIX = ipaddress.IPv6Address("64:ff9b::").packed[:4]
_IPV4_TRANSLATED_PREFIX = b"\x00" * 8 + b"\xff\xff\x00\x00"
_ISATAP_INTERFACE_PREFIXES = frozenset((b"\x00\x00\x5e\xfe", b"\x02\x00\x5e\xfe"))
_IPV4_SPECIAL_NON_GLOBAL = tuple(ipaddress.IPv4Network(network) for network in (
    "0.0.0.0/8",
    "100.64.0.0/10",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.31.196.0/24",
    "192.52.193.0/24",
    "192.88.99.0/24",
    "192.175.48.0/24",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
))
_IPV6_SPECIAL_NON_GLOBAL = tuple(ipaddress.IPv6Network(network) for network in (
    "100::/64",
    "100:0:0:1::/64",
    "2001::/23",
    "2001:db8::/32",
    "2002::/16",
    "2620:4f:8000::/48",
    "3fff::/20",
    "5f00::/16",
))


def _syntax(message: str, offset: int = 0, detail: Optional[Mapping[str, Any]] = None) -> LdapCageError:
    return LdapCageError(URL_SYNTAX, message, detail, offset)


def _validate_percent_escapes(text: str, offset_base: int) -> None:
    index = 0
    while index < len(text):
        if text[index] == "%":
            if index + 2 >= len(text) or not is_hex_digit(text[index + 1]) or not is_hex_digit(text[index + 2]):
                raise _syntax("percent escape must contain two hexadecimal digits", offset_base + index)
            index += 3
            continue
        index += 1


def _percent_decode_bytes(text: str, offset_base: int = 0) -> bytes:
    output = bytearray()
    index = 0
    while index < len(text):
        character = text[index]
        if character == "%":
            if index + 2 >= len(text) or not is_hex_digit(text[index + 1]) or not is_hex_digit(text[index + 2]):
                raise _syntax("percent escape must contain two hexadecimal digits", offset_base + index)
            output.append(int(text[index + 1:index + 3], 16))
            index += 3
            continue
        output.extend(utf8_bytes_permissive(character))
        index += 1
    return bytes(output)


def _percent_decode_text(text: str, offset_base: int = 0) -> str:
    data = _percent_decode_bytes(text, offset_base)
    valid, decoded = decode_utf8(data)
    if not valid or decoded is None:
        raise _syntax("percent encoded data is not valid UTF-8", offset_base)
    return decoded


def _parse_port(text: str, offset: int) -> int:
    if not text or not text.isdigit():
        raise _syntax("URL port must contain only decimal digits", offset)
    if len(text) > 5:
        raise _syntax("URL port is outside the valid range", offset)
    port = int(text)
    if port > 65535:
        raise _syntax("URL port is outside the valid range", offset)
    return port


def _parse_authority(authority: str, offset_base: int, allow_percent_host: bool = False) -> Tuple[str, Optional[int], bool, bool]:
    _validate_percent_escapes(authority, offset_base)
    credentials = "@" in authority
    hostport = authority.rsplit("@", 1)[1] if credentials else authority
    host_raw = ""
    port: Optional[int] = None
    bracketed = False
    if hostport.startswith("["):
        bracketed = True
        close = hostport.find("]")
        if close < 0:
            raise _syntax("IPv6 host literal is missing its closing bracket", offset_base)
        host_raw = hostport[1:close]
        remainder = hostport[close + 1:]
        if remainder:
            if not remainder.startswith(":"):
                raise _syntax("unexpected data after an IPv6 host literal", offset_base + close)
            port = _parse_port(remainder[1:], offset_base + close + 1)
    else:
        if "[" in hostport or "]" in hostport:
            raise _syntax("IPv6 bracket characters are only valid around a complete host literal", offset_base)
        colon_count = hostport.count(":")
        if colon_count > 1:
            raise _syntax("IPv6 literals in LDAP URLs must be enclosed in square brackets", offset_base)
        if colon_count == 1:
            split = hostport.rfind(":")
            host_raw = hostport[:split]
            if not host_raw:
                raise _syntax("URL port cannot be present without a host", offset_base + split)
            port = _parse_port(hostport[split + 1:], offset_base + split + 1)
        else:
            host_raw = hostport
    if host_raw and "%" in host_raw and not allow_percent_host:
        raise _syntax("ldap and ldaps URL hosts must be literal unencoded host data", offset_base)
    host = _percent_decode_text(host_raw, offset_base) if host_raw else ""
    return host, port, credentials, bracketed


def _clamped_decimal(text: str, base: int) -> int:
    value = 0
    for character in text:
        digit = int(character, base)
        value = value * base + digit
        if value > 0xFFFFFFFF:
            return 0x100000000
    return value


def _parse_inet_number_part(part: str) -> Tuple[Optional[int], bool, bool]:
    """Return value, numeric, invalid for one inet_aton-style numeric part."""
    if _HEX_PART_RE.match(part):
        digits = part[2:].lstrip("0") or "0"
        if len(digits) > 8:
            return None, True, True
        return int(digits, 16), True, False
    if _DECIMAL_RE.match(part):
        if len(part) > 1 and part.startswith("0"):
            if any(character in "89" for character in part):
                return None, True, True
            digits = part.lstrip("0") or "0"
            if len(digits) > 11:
                return None, True, True
            return _clamped_decimal(digits, 8), True, False
        digits = part.lstrip("0") or "0"
        if len(digits) > 10:
            return None, True, True
        return _clamped_decimal(digits, 10), True, False
    return None, False, False


def _parse_ipv4_literal(host: str) -> Optional[Dict[str, Any]]:
    parts = host.split(".")
    if len(parts) > 4 or any(part == "" for part in parts):
        return None
    values = []
    numeric = False
    invalid_numeric = False
    for part in parts:
        value, is_numeric, invalid = _parse_inet_number_part(part)
        if not is_numeric:
            return None
        numeric = True
        if invalid:
            invalid_numeric = True
        values.append(value if value is not None else 0)
    if not numeric:
        return None
    if invalid_numeric:
        return {"ambiguous": True, "value": None, "canonical": None}
    remaining_bytes = 5 - len(parts)
    last_maximum = (1 << (remaining_bytes * 8)) - 1
    for value in values[:-1]:
        if value > 0xFF:
            return {"ambiguous": True, "value": None, "canonical": None}
    if values[-1] > last_maximum or values[-1] > 0xFFFFFFFF:
        return {"ambiguous": True, "value": None, "canonical": None}
    number = 0
    for index, value in enumerate(values[:-1]):
        number += value << (8 * (3 - index))
    number += values[-1]
    if number > 0xFFFFFFFF:
        return {"ambiguous": True, "value": None, "canonical": None}
    canonical = ".".join(str((number >> shift) & 0xFF) for shift in (24, 16, 8, 0))
    return {"ambiguous": False, "value": number, "canonical": canonical}


def _classify_ipv4(value: int) -> Tuple[str, str]:
    if value in _METADATA_IPV4:
        return "cloud_metadata", "cloud instance metadata or pod identity endpoint"
    first = (value >> 24) & 0xFF
    second = (value >> 16) & 0xFF
    if first == 127:
        return "loopback", "IPv4 loopback address"
    if first == 10 or (first == 172 and 16 <= second <= 31) or (first == 192 and second == 168):
        return "private", "RFC 1918 private address"
    if first == 169 and second == 254:
        return "link_local", "IPv4 link-local address"
    if first == 100 and 64 <= second <= 127:
        return "non_global", "shared carrier grade NAT address"
    address = ipaddress.IPv4Address(value)
    if any(address in network for network in _IPV4_SPECIAL_NON_GLOBAL):
        return "non_global", "special-use, documentation, benchmarking, multicast, or reserved address"
    return "public", "public IPv4 address"


def _classify_embedded_ipv4(value: int, prefix: str) -> Tuple[str, str, bool]:
    category, label = _classify_ipv4(value)
    return category, prefix + " " + label, True


def _classify_ipv6(address: ipaddress.IPv6Address) -> Tuple[str, str, bool]:
    if address in _METADATA_IPV6:
        return "cloud_metadata", "cloud instance metadata or pod identity endpoint", False
    if address.ipv4_mapped is not None:
        category, label, embedded = _classify_embedded_ipv4(int(address.ipv4_mapped), "IPv4-mapped IPv6")
        return category, label, embedded
    packed = address.packed
    if packed[:12] == b"\x00" * 12 and int(address) not in (0, 1):
        category, label, embedded = _classify_embedded_ipv4(int(address) & 0xFFFFFFFF, "IPv4-compatible IPv6")
        return category, label, embedded
    if packed[:12] == _IPV4_TRANSLATED_PREFIX:
        category, label, embedded = _classify_embedded_ipv4(int(address) & 0xFFFFFFFF, "IPv4-translated IPv6")
        return category, label, embedded
    if packed[:12] == _NAT64_WELL_KNOWN_PREFIX:
        category, label, embedded = _classify_embedded_ipv4(int(address) & 0xFFFFFFFF, "NAT64 IPv4-embedded")
        return category, label, embedded
    if packed[8:12] in _ISATAP_INTERFACE_PREFIXES:
        category, label, embedded = _classify_embedded_ipv4(int.from_bytes(packed[12:16], "big"), "ISATAP IPv4-embedded")
        return category, label, embedded
    if packed[:4] == _NAT64_TRANSITION_PREFIX:
        return "non_global", "NAT64 transition address", False
    if address.is_loopback:
        return "loopback", "IPv6 loopback address", False
    if address.is_unspecified:
        return "non_global", "IPv6 unspecified address", False
    if (packed[0] & 0xFE) == 0xFC:
        return "private", "IPv6 unique local address", False
    if int(address) >> 112 == 0xFE80 or (packed[0] == 0xFE and 0x80 <= packed[1] <= 0xBF):
        return "link_local", "IPv6 link-local address", False
    if address.is_multicast:
        return "non_global", "IPv6 multicast address", False
    if address.sixtofour is not None:
        return "non_global", "6to4 transition address", False
    if address.teredo is not None:
        return "non_global", "Teredo transition address", False
    if any(address in network for network in _IPV6_SPECIAL_NON_GLOBAL):
        return "non_global", "IPv6 special-use, documentation, transition, or reserved address", False
    if not address.is_global:
        return "non_global", "IPv6 reserved or non-global address", False
    return "public", "public IPv6 address", False


def _valid_dns_name(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    labels = host.split(".")
    for label in labels:
        if not label or len(label) > 63:
            return False
        if _DNS_LABEL_RE.match(label) is None:
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
    return True


def _classify_ldapi_host(host: str) -> HostInfo:
    if host == "":
        return HostInfo(category="missing", label="missing host", host="")
    if host.startswith("/") and not has_control_or_bidi(host) and "\x00" not in host:
        return HostInfo(category="ldapi_socket", label="local LDAP IPC socket path", host=host)
    return HostInfo(category="invalid", label="ldapi host is not a valid percent-encoded absolute socket path", host=host)


def _classify_host(host: str, bracketed: bool) -> HostInfo:
    if host == "":
        return HostInfo(category="missing", label="missing host", host="")
    lower = host.lower().rstrip(".")
    if lower == "":
        return HostInfo(category="invalid", label="invalid DNS host name", host=lower)
    if lower == "localhost" or lower.endswith(".localhost"):
        return HostInfo(category="loopback", label="localhost host name", host=lower)
    if bracketed or ":" in lower:
        if "%" in lower:
            return HostInfo(category="invalid", label="IPv6 zone identifiers are not accepted", host=lower, literal="ipv6")
        try:
            address = ipaddress.IPv6Address(lower)
        except ipaddress.AddressValueError:
            return HostInfo(category="invalid", label="invalid IPv6 literal", host=lower, literal="ipv6")
        category, label, embedded = _classify_ipv6(address)
        return HostInfo(category=category, label=label, host=lower, literal="ipv6", embedded_ipv4=embedded)
    ipv4 = _parse_ipv4_literal(lower)
    if ipv4 is not None:
        if ipv4["ambiguous"]:
            return HostInfo(category="ambiguous_numeric", label="ambiguous numeric IPv4 encoding", host=lower, literal="ipv4")
        category, label = _classify_ipv4(ipv4["value"])
        return HostInfo(
            category=category,
            label=label,
            host=lower,
            literal="ipv4",
            canonical_ipv4=ipv4["canonical"],
            noncanonical_ipv4=ipv4["canonical"] != lower,
        )
    if has_control_or_bidi(lower):
        return HostInfo(category="invalid", label="host contains a control or bidirectional formatting character", host=lower)
    if any(ord(character) > 0x7E for character in lower):
        return HostInfo(category="internationalized", label="internationalized host name", host=lower)
    if not _valid_dns_name(lower):
        return HostInfo(category="invalid", label="invalid DNS host name", host=lower)
    return HostInfo(category="hostname", label="DNS host name", host=lower)


def _parse_extensions(text: str, offset_base: int) -> Tuple[LdapUrlExtension, ...]:
    if text == "":
        return ()
    output = []
    for item in text.split(","):
        if item == "":
            raise _syntax("LDAP URL extension list contains an empty entry", offset_base)
        critical = item.startswith("!")
        body = item[1:] if critical else item
        equals = body.find("=")
        raw_type = body if equals < 0 else body[:equals]
        raw_value = None if equals < 0 else body[equals + 1:]
        extension_type = _percent_decode_text(raw_type, offset_base)
        if not validate_attribute_type(extension_type):
            raise _syntax("LDAP URL extension type is invalid", offset_base)
        value = None if raw_value is None else _percent_decode_text(raw_value, offset_base)
        output.append(LdapUrlExtension(critical=critical, type=extension_type, value=value))
    return tuple(output)


def parse_ldap_url(url: Any) -> ParsedLdapUrl:
    """Parse an ldap, ldaps, or ldapi URL using RFC 4516 structure."""
    assert_string(url, "url")
    if len(url) > URL_PARSER_LIMIT:
        raise LdapCageError(INPUT_TOO_LARGE, "LDAP URL exceeds the parser input limit", {"limit": URL_PARSER_LIMIT, "length": len(url)})
    scheme_match = _SCHEME_RE.match(url)
    if scheme_match is None:
        raise _syntax("LDAP URL must use an explicit scheme followed by ://", 0)
    scheme = scheme_match.group(1).lower()
    if scheme not in LDAP_SCHEMES:
        raise _syntax("URL scheme must be ldap, ldaps, or ldapi", 0)
    if "#" in url:
        raise _syntax("LDAP URLs do not allow fragment components", url.find("#"))

    authority_start = scheme_match.end()
    authority_end = len(url)
    for marker in ("/", "?"):
        index = url.find(marker, authority_start)
        if index >= 0 and index < authority_end:
            authority_end = index
    authority_text = url[authority_start:authority_end]
    host, port, credentials, bracketed = _parse_authority(authority_text, authority_start, allow_percent_host=scheme == "ldapi")
    rest = url[authority_end:]
    if rest.startswith("?"):
        raise _syntax("LDAP URL query components require a slash before the question mark", authority_end)
    if rest and not rest.startswith("/"):
        raise _syntax("LDAP URL path must begin with a slash", authority_end)
    path_and_query = rest[1:] if rest else ""
    pieces = path_and_query.split("?")
    if len(pieces) > 5:
        raise _syntax("LDAP URL contains too many question mark separated components", authority_end)

    raw_dn = pieces[0]
    if "/" in raw_dn:
        raise _syntax("slash characters inside an LDAP URL DN must be percent encoded", authority_end + 1)
    dn = _percent_decode_text(raw_dn, authority_end + 1)
    try:
        parse_dn(dn)
    except LdapCageError as error:
        raise _syntax("LDAP URL contains an invalid embedded distinguished name", authority_end + 1, {"message": error.reason, "offset": error.offset}) from None

    raw_attributes = pieces[1] if len(pieces) > 1 else ""
    attributes = []
    if raw_attributes:
        for raw_attribute in raw_attributes.split(","):
            if raw_attribute == "":
                raise _syntax("LDAP URL attribute list contains an empty entry", authority_end)
            attribute = _percent_decode_text(raw_attribute, authority_end)
            if not validate_attribute_description(attribute):
                raise _syntax("LDAP URL attribute list contains an invalid attribute description", authority_end)
            canonical = canonicalize_attribute_name(attribute)
            attributes.append(canonical)
    scope = _percent_decode_text(pieces[2], authority_end) if len(pieces) > 2 else ""
    if scope not in ("", "base", "one", "sub"):
        raise _syntax("LDAP URL scope must be base, one, or sub", authority_end)
    filter_text = _percent_decode_text(pieces[3], authority_end) if len(pieces) > 3 else ""
    if filter_text:
        try:
            parse_filter(filter_text)
        except LdapCageError as error:
            raise _syntax("LDAP URL contains an invalid embedded search filter", authority_end, {"message": error.reason, "offset": error.offset}) from None
    raw_extensions = pieces[4] if len(pieces) > 4 else ""
    extensions = _parse_extensions(raw_extensions, authority_end)
    host_info = _classify_ldapi_host(host) if scheme == "ldapi" else _classify_host(host, bracketed)
    return ParsedLdapUrl(
        scheme=scheme,
        host=host,
        port=port,
        credentials=credentials,
        host_info=host_info,
        dn=dn,
        attributes=tuple(attributes),
        scope=scope if scope else None,
        filter=filter_text if filter_text else None,
        extensions=extensions,
    )


def _push_finding(findings: List[Any], finding: Any, max_findings: int, state: Dict[str, Any]) -> None:
    state["total"] += 1
    if len(findings) < max_findings:
        findings.append(finding)
    else:
        state["capped"] = True
        state["suppressed"] += 1


def _clone_with_component(finding: Any, component: str) -> Any:
    return make_finding(
        finding.code,
        finding.severity,
        finding.message,
        finding.offset,
        finding.attribute,
        component,
        finding.detail,
    )


def _merge_nested_findings(report: Any, component: str, policy: Any, findings: List[Any], state: Dict[str, Any]) -> None:
    for finding in report.findings:
        _push_finding(findings, _clone_with_component(finding, component), policy.max_findings, state)
    nested_suppressed = report.stats.suppressed_findings
    if nested_suppressed:
        state["total"] += nested_suppressed
        state["suppressed"] += nested_suppressed
        state["capped"] = True


def _push_host_finding(classification: HostInfo, policy: Any, findings: List[Any], state: Dict[str, Any]) -> None:
    category = classification.category
    detail = {"category": category, "host_kind": classification.literal or "name"}
    if category == "cloud_metadata":
        severity = "low" if policy.allow_cloud_metadata else "critical"
        _push_finding(findings, make_finding(FINDING_CODES["URL_CLOUD_METADATA"], severity, "LDAP URL targets the cloud instance metadata or pod identity service", detail={"host_kind": classification.literal or "literal"}), policy.max_findings, state)
        return
    blocked = False
    message = None
    if category == "loopback" and not policy.allow_loopback_hosts:
        blocked = True
        message = "LDAP URL targets a loopback host"
    elif category == "private" and not policy.allow_private_hosts:
        blocked = True
        message = "LDAP URL targets a private network host"
    elif category == "link_local" and not policy.allow_link_local_hosts:
        blocked = True
        message = "LDAP URL targets a link-local host"
    elif category in ("non_global", "ambiguous_numeric", "invalid"):
        blocked = True
        if category == "non_global":
            message = "LDAP URL targets a non-global or reserved address"
        elif category == "ambiguous_numeric":
            message = "LDAP URL host uses an ambiguous numeric IP encoding"
        else:
            message = "LDAP URL host is not a valid DNS name or IP literal"
    if blocked:
        _push_finding(findings, make_finding(FINDING_CODES["URL_UNTRUSTED_HOST"], "high", message, detail=detail), policy.max_findings, state)
    if classification.noncanonical_ipv4:
        _push_finding(findings, make_finding(FINDING_CODES["URL_NUMERIC_HOST_ENCODING"], "high", "IPv4 host uses decimal, octal, hexadecimal, collapsed, or non-canonical encoding", detail={"canonical_ipv4": classification.canonical_ipv4}), policy.max_findings, state)
    if classification.embedded_ipv4:
        _push_finding(findings, make_finding(FINDING_CODES["URL_NUMERIC_HOST_ENCODING"], "high", "IPv6 host embeds an IPv4 address", detail={"host_kind": "ipv6"}), policy.max_findings, state)
    if category == "internationalized":
        _push_finding(findings, make_finding(FINDING_CODES["URL_INTERNATIONALIZED_HOST"], "medium", "internationalized host names require explicit IDN review before use"), policy.max_findings, state)


def _audit_extensions(parsed: ParsedLdapUrl, policy: Any, findings: List[Any], state: Dict[str, Any]) -> None:
    for extension in parsed.extensions:
        if has_control_or_bidi(extension.type) or (extension.value is not None and has_control_or_bidi(extension.value)):
            detail = {"extension_type": extension.type}
            _push_finding(findings, make_finding(FINDING_CODES["URL_CONTROL_CHARACTER"], "high", "LDAP URL extension contains a control, bidirectional formatting, or line separator character", component="extensions", detail=detail), policy.max_findings, state)


def _audit_requested_attributes(parsed: ParsedLdapUrl, policy: Any, findings: List[Any], state: Dict[str, Any]) -> None:
    denied = frozenset(policy.denied_attributes)
    allowed = None if policy.allowed_attributes is None else frozenset(policy.allowed_attributes)
    sensitive = frozenset(policy.sensitive_attributes)
    for attribute in parsed.attributes:
        base = attribute_base_name(attribute)
        if attribute in denied or base in denied:
            _push_finding(findings, make_finding(FINDING_CODES["URL_ATTRIBUTE_DENIED"], "critical", "LDAP URL requests an attribute denied by policy", attribute=attribute, component="attributes"), policy.max_findings, state)
        if allowed is not None and attribute not in allowed and base not in allowed:
            _push_finding(findings, make_finding(FINDING_CODES["URL_ATTRIBUTE_NOT_ALLOWED"], "high", "LDAP URL requests an attribute outside the policy allowlist", attribute=attribute, component="attributes"), policy.max_findings, state)
        if attribute in sensitive or base in sensitive:
            severity = "high" if policy.block_sensitive_attributes else "medium"
            _push_finding(findings, make_finding(FINDING_CODES["URL_SENSITIVE_ATTRIBUTE"], severity, "LDAP URL requests a password, secret, token, or key attribute", attribute=attribute, component="attributes"), policy.max_findings, state)


def _finish_url_audit(url: Any, policy: Any, findings: List[Any], state: Dict[str, Any], parsed: Optional[ParsedLdapUrl]) -> UrlAuditResult:
    capped = bool(state["capped"])
    safe = not capped and not any(finding.severity in BLOCKING_SEVERITIES for finding in findings)
    length = len(url) if isinstance(url, str) else 0
    if parsed is None:
        metrics = UrlMetrics(length=length)
        summary = None
    else:
        metrics = UrlMetrics(
            length=length,
            attributes=len(parsed.attributes),
            extensions=len(parsed.extensions),
            has_explicit_filter=parsed.filter is not None,
            host_category=parsed.host_info.category,
            scheme=parsed.scheme,
        )
        summary = UrlSummary(
            scheme=parsed.scheme,
            host=parsed.host,
            port=parsed.port,
            dn=parsed.dn,
            attributes=parsed.attributes,
            scope=parsed.scope,
            has_explicit_filter=parsed.filter is not None,
            extensions=parsed.extensions,
        )
    stats = Stats(
        findings_total=state["total"],
        findings_returned=len(findings),
        findings_capped=capped,
        suppressed_findings=state["suppressed"],
    )
    return UrlAuditResult(safe=safe, findings=tuple(findings), metrics=metrics, url=summary, policy=policy.name, stats=stats)


def audit_ldap_url(url: Any, policy: Any = None) -> UrlAuditResult:
    """Audit an LDAP URL for syntax, injection, cleartext, and SSRF risk."""
    resolved = resolve_policy(policy)
    findings: List[Any] = []
    state = {"capped": False, "total": 0, "suppressed": 0}
    if not isinstance(url, str):
        _push_finding(findings, make_finding(FINDING_CODES["URL_SYNTAX"], "critical", "LDAP URL must be a string"), resolved.max_findings, state)
        return _finish_url_audit(url, resolved, findings, state, None)
    if len(url) > resolved.max_url_length:
        _push_finding(findings, make_finding(FINDING_CODES["URL_TOO_LONG"], "high", "LDAP URL length exceeds policy budget", detail={"length": len(url), "maximum": resolved.max_url_length}), resolved.max_findings, state)
    if has_control_or_bidi(url):
        _push_finding(findings, make_finding(FINDING_CODES["URL_CONTROL_CHARACTER"], "high", "LDAP URL contains a control or bidirectional formatting character"), resolved.max_findings, state)
    try:
        parsed = parse_ldap_url(url)
    except LdapCageError as error:
        _push_finding(findings, make_finding(FINDING_CODES["URL_SYNTAX"], "critical", error.reason, error.offset, detail=error.detail), resolved.max_findings, state)
        return _finish_url_audit(url, resolved, findings, state, None)

    if parsed.scheme == "ldap" and not resolved.allow_cleartext_ldap:
        _push_finding(findings, make_finding(FINDING_CODES["URL_CLEARTEXT"], "high", "cleartext ldap:// URLs expose bind credentials and directory data"), resolved.max_findings, state)
    if parsed.scheme == "ldapi" and not resolved.allow_ldapi:
        _push_finding(findings, make_finding(FINDING_CODES["URL_LDAPI_BLOCKED"], "critical", "ldapi:// local socket URLs are blocked because they can reach host-local services"), resolved.max_findings, state)
    if parsed.credentials and not resolved.allow_credentials_in_url:
        _push_finding(findings, make_finding(FINDING_CODES["URL_CREDENTIALS"], "critical", "LDAP URL authority contains credential-like user information"), resolved.max_findings, state)
    if parsed.host == "" and not resolved.allow_missing_url_host:
        _push_finding(findings, make_finding(FINDING_CODES["URL_HOST_MISSING"], "high", "LDAP URL does not name a host"), resolved.max_findings, state)
    if parsed.extensions and not resolved.allow_url_extensions:
        _push_finding(findings, make_finding(FINDING_CODES["URL_EXTENSION_DENIED"], "high", "LDAP URL extensions are disabled by policy", detail={"count": len(parsed.extensions)}), resolved.max_findings, state)
    if any(extension.critical for extension in parsed.extensions):
        _push_finding(findings, make_finding(FINDING_CODES["URL_CRITICAL_EXTENSION"], "high", "LDAP URL contains an unknown critical extension", detail={"count": len(parsed.extensions)}), resolved.max_findings, state)
    if len(parsed.attributes) > resolved.max_url_attributes:
        _push_finding(findings, make_finding(FINDING_CODES["URL_TOO_MANY_ATTRIBUTES"], "high", "LDAP URL requested attribute count exceeds policy budget", detail={"count": len(parsed.attributes), "maximum": resolved.max_url_attributes}), resolved.max_findings, state)
    if parsed.host:
        _push_host_finding(parsed.host_info, resolved, findings, state)
    _audit_extensions(parsed, resolved, findings, state)
    _audit_requested_attributes(parsed, resolved, findings, state)

    dn_report = audit_dn(parsed.dn, resolved)
    _merge_nested_findings(dn_report, "dn", resolved, findings, state)
    if parsed.filter is not None:
        filter_report = audit_filter(parsed.filter, resolved)
        _merge_nested_findings(filter_report, "filter", resolved, findings, state)
    return _finish_url_audit(url, resolved, findings, state, parsed)


def _first_blocking_finding(report: Any) -> Optional[Any]:
    for finding in report.findings:
        if finding.severity in BLOCKING_SEVERITIES:
            return finding
    return None


def validate_ldap_url(url: Any, policy: Any = None) -> bool:
    """Return True for an acceptable LDAP URL or raise a typed error."""
    parse_ldap_url(url)
    report = audit_ldap_url(url, policy)
    if not report.safe:
        blocking = _first_blocking_finding(report)
        message = blocking.message if blocking is not None else "LDAP URL audit findings exceeded the finding budget"
        offset = blocking.offset if blocking is not None else None
        detail = blocking.as_dict() if blocking is not None else {"findings_capped": True}
        raise LdapCageError(URL_UNSAFE, message, detail, offset)
    return True


def is_safe_ldap_url(url: Any, policy: Any = None) -> bool:
    try:
        return audit_ldap_url(url, policy).safe
    except Exception:
        return False
