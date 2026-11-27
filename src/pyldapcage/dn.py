"""RFC 4514 distinguished name parser, escaper, builder, and containment guard."""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from ._util import (
    assert_string,
    attribute_base_name,
    bytes_to_hex,
    canonicalize_attribute_type,
    decode_utf8,
    has_control_or_bidi,
    is_hex_digit,
    normalize_text_scalar,
    utf8_bytes_permissive,
    utf8_bytes_strict,
    validate_attribute_type,
)
from .errors import (
    BLOCKING_SEVERITIES,
    DN_SYNTAX,
    DN_UNSAFE,
    FINDING_CODES,
    INPUT_TOO_LARGE,
    INPUT_TYPE,
    LdapCageError,
)
from .policy import resolve_policy
from .types import DnAuditResult, DnMetrics, ParsedDn, Rdn, RdnComponent, Stats, make_finding

PARSER_INPUT_LIMIT = 1024 * 1024
ESCAPABLE_DN_CHARACTERS = frozenset((" ", '"', "#", "+", ",", ";", "<", "=", ">", "\\"))


def _syntax(message: str, offset: int = 0, detail: Optional[Mapping[str, Any]] = None) -> LdapCageError:
    return LdapCageError(DN_SYNTAX, message, detail, offset)


def _validate_dn_input(dn: Any) -> str:
    assert_string(dn, "dn")
    if len(dn) > PARSER_INPUT_LIMIT:
        raise LdapCageError(INPUT_TOO_LARGE, "distinguished name exceeds the parser input limit", {"limit": PARSER_INPUT_LIMIT, "length": len(dn)})
    return dn


def _read_attribute_type(dn: str, position: List[int]) -> Tuple[str, str, int]:
    start = position[0]
    while position[0] < len(dn) and dn[position[0]] != "=":
        character = dn[position[0]]
        if character in ",+":
            raise _syntax("relative distinguished name is missing an equals sign", start)
        position[0] += 1
    if position[0] >= len(dn):
        raise _syntax("attribute type is missing an equals sign", start)
    if position[0] == start:
        raise _syntax("attribute type is empty", start)
    attribute = dn[start:position[0]]
    if not validate_attribute_type(attribute):
        raise _syntax("attribute type is not a valid descriptor or numeric OID", start)
    position[0] += 1
    canonical = canonicalize_attribute_type(attribute)
    return attribute, canonical, start


def _read_hex_value(dn: str, position: List[int], value_start: int) -> Tuple[bytes, str]:
    index = position[0] + 1
    while index < len(dn) and dn[index] not in ",+":
        if not is_hex_digit(dn[index]):
            raise _syntax("BER hexadecimal DN value contains a non-hexadecimal character", index)
        index += 1
    digits = dn[position[0] + 1:index]
    if not digits or len(digits) % 2:
        raise _syntax("BER hexadecimal DN value must contain an even non-zero number of digits", value_start)
    data = bytes(int(digits[cursor:cursor + 2], 16) for cursor in range(0, len(digits), 2))
    position[0] = index
    return data, dn[value_start:index]


def _read_dn_value(dn: str, position: List[int]) -> Tuple[bytes, bool, str]:
    value_start = position[0]
    if position[0] < len(dn) and dn[position[0]] == "#":
        data, raw = _read_hex_value(dn, position, value_start)
        return data, True, raw

    output = bytearray()
    units = 0
    last_direct_space = False
    while position[0] < len(dn):
        character = dn[position[0]]
        if character in ",+":
            break
        if character == "=":
            raise _syntax("equals signs inside DN values must be escaped", position[0])
        if character == "\\":
            if position[0] + 1 >= len(dn):
                raise _syntax("DN value ends after a backslash", position[0])
            first = dn[position[0] + 1]
            second = dn[position[0] + 2] if position[0] + 2 < len(dn) else ""
            if second and is_hex_digit(first) and is_hex_digit(second):
                output.append(int(first + second, 16))
                position[0] += 3
            elif first in ESCAPABLE_DN_CHARACTERS:
                output.extend(first.encode("ascii"))
                position[0] += 2
            else:
                raise _syntax("DN value contains an invalid backslash escape", position[0])
            units += 1
            last_direct_space = False
            continue
        codepoint = ord(character)
        if codepoint < 0x20 or 0x7F <= codepoint <= 0x9F:
            raise _syntax("DN value contains an unescaped control character", position[0])
        if character in ('"', ";", "<", ">"):
            raise _syntax("special DN character must be escaped in a value", position[0])
        if units == 0 and character == " ":
            raise _syntax("leading spaces in DN values must be escaped", position[0])
        output.extend(utf8_bytes_permissive(character))
        position[0] += 1
        units += 1
        last_direct_space = character == " "
    if last_direct_space:
        raise _syntax("trailing spaces in DN values must be escaped", position[0] - 1)
    return bytes(output), False, dn[value_start:position[0]]


def _parse_atv(dn: str, position: List[int]) -> RdnComponent:
    attribute, attribute_key, start = _read_attribute_type(dn, position)
    value_start = position[0]
    data, hex_value, raw = _read_dn_value(dn, position)
    valid, decoded = decode_utf8(data)
    return RdnComponent(
        attribute=attribute,
        attribute_key=attribute_key,
        raw_value=raw,
        value=decoded,
        valid_utf8=valid,
        value_bytes=data,
        value_hex=bytes_to_hex(data),
        hex_value=hex_value,
        start=start,
        value_start=value_start,
        end=position[0],
    )


def _parse_rdn(dn: str, position: List[int]) -> Rdn:
    start = position[0]
    components = []
    seen = set()
    while True:
        component = _parse_atv(dn, position)
        if component.attribute_key in seen:
            raise _syntax("multi-valued RDN cannot contain the same attribute type twice", component.start)
        seen.add(component.attribute_key)
        components.append(component)
        if position[0] < len(dn) and dn[position[0]] == "+":
            position[0] += 1
            if position[0] >= len(dn) or dn[position[0]] in ",+":
                raise _syntax("plus sign must be followed by another attribute type and value", position[0])
            continue
        break
    return Rdn(type="rdn", components=tuple(components), start=start, end=position[0])


def escape_dn_bytes(data: Any) -> str:
    """Escape bytes as a conservative valid RFC 4514 DN value."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise LdapCageError(INPUT_TYPE, "data must be bytes, bytearray, or memoryview", {"actual": type(data).__name__})
    try:
        length = len(data)
    except (TypeError, ValueError):
        raise LdapCageError(INPUT_TYPE, "data must be a readable bytes-like object") from None
    if length > PARSER_INPUT_LIMIT:
        raise LdapCageError(INPUT_TOO_LARGE, "byte input exceeds the escaping input limit", {"limit": PARSER_INPUT_LIMIT, "length": length})
    try:
        copied = bytes(data)
    except (TypeError, ValueError):
        raise LdapCageError(INPUT_TYPE, "data must be a readable bytes-like object") from None
    output = []
    for index, byte in enumerate(copied):
        leading = index == 0
        trailing = index == len(copied) - 1
        if byte == 0 or byte < 0x20 or byte >= 0x7F:
            output.append("\\" + format(byte, "02X"))
            continue
        character = chr(byte)
        if character in (",", "+", '"', "\\", "<", ">", ";", "="):
            output.append("\\" + character)
        elif character == " " and (leading or trailing):
            output.append("\\ ")
        elif character == "#" and leading:
            output.append("\\#")
        else:
            output.append(character)
    return "".join(output)


def escape_dn_value(value: Any) -> str:
    """Escape a text value for exact safe use inside an RFC 4514 DN."""
    assert_string(value, "value")
    return escape_dn_bytes(utf8_bytes_strict(value, "value"))


def _canonical_rdn(rdn: Rdn) -> str:
    sortable = []
    for component in rdn.components:
        form = "#" if component.hex_value else "="
        sortable.append((component.attribute_key + form + component.value_hex, component))
    pieces = []
    for _, component in sorted(sortable, key=lambda item: item[0]):
        if component.hex_value:
            pieces.append(component.attribute_key + "=#" + component.value_hex.upper())
        else:
            pieces.append(component.attribute_key + "=" + escape_dn_bytes(component.value_bytes))
    return "+".join(pieces)


def _canonical_dn(rdns: Sequence[Rdn]) -> str:
    return ",".join(_canonical_rdn(rdn) for rdn in rdns)


def parse_dn(dn: Any) -> ParsedDn:
    """Parse an RFC 4514 distinguished name with strict security validation."""
    dn = _validate_dn_input(dn)
    if dn == "":
        metrics = DnMetrics(length=0, rdn_count=0, multivalued_rdns=0, max_components=0, hex_values=0)
        return ParsedDn(dn=dn, rdns=(), canonical="", metrics=metrics)
    position = [0]
    rdns = []
    while position[0] < len(dn):
        if dn[position[0]] == ",":
            raise _syntax("distinguished name contains an empty RDN", position[0])
        rdn = _parse_rdn(dn, position)
        rdns.append(rdn)
        if position[0] == len(dn):
            break
        if dn[position[0]] != ",":
            raise _syntax("RDN must end at a comma or at the end of the distinguished name", position[0])
        position[0] += 1
        if position[0] == len(dn):
            raise _syntax("distinguished name cannot end with a comma", position[0] - 1)
    multivalued = sum(1 for rdn in rdns if len(rdn.components) > 1)
    max_components = max((len(rdn.components) for rdn in rdns), default=0)
    hex_values = sum(1 for rdn in rdns for component in rdn.components if component.hex_value)
    metrics = DnMetrics(length=len(dn), rdn_count=len(rdns), multivalued_rdns=multivalued, max_components=max_components, hex_values=hex_values)
    return ParsedDn(dn=dn, rdns=tuple(rdns), canonical=_canonical_dn(rdns), metrics=metrics)


def _component_key(component: RdnComponent) -> str:
    form = "#" if component.hex_value else "="
    return component.attribute_key + form + component.value_hex


def _rdn_equals(left: Rdn, right: Rdn) -> bool:
    if len(left.components) != len(right.components):
        return False
    return sorted(_component_key(component) for component in left.components) == sorted(_component_key(component) for component in right.components)


def is_dn_within_base(dn: Any, base_dn: Any) -> bool:
    """Return whether dn is inside base_dn using exact complete-RDN suffix comparison."""
    try:
        child = parse_dn(dn)
        base = parse_dn(base_dn)
    except Exception:
        return False
    if len(base.rdns) > len(child.rdns):
        return False
    offset = len(child.rdns) - len(base.rdns)
    for index in range(len(base.rdns)):
        if not _rdn_equals(child.rdns[offset + index], base.rdns[index]):
            return False
    return True


def _push_finding(findings: List[Any], finding: Any, max_findings: int, state: Dict[str, Any]) -> None:
    state["total"] += 1
    if len(findings) < max_findings:
        findings.append(finding)
    else:
        state["capped"] = True
        state["suppressed"] += 1


def _audit_dn_attributes(parsed: ParsedDn, policy: Any, findings: List[Any], state: Dict[str, Any]) -> None:
    denied = frozenset(policy.denied_attributes)
    allowed = None if policy.allowed_attributes is None else frozenset(policy.allowed_attributes)
    sensitive = frozenset(policy.sensitive_attributes)
    for rdn in parsed.rdns:
        for component in rdn.components:
            key = component.attribute_key
            base = attribute_base_name(key)
            if key in denied or base in denied:
                _push_finding(findings, make_finding(FINDING_CODES["DN_ATTRIBUTE_DENIED"], "critical", "DN attribute is denied by policy", component.start, component.attribute), policy.max_findings, state)
            if allowed is not None and key not in allowed and base not in allowed:
                _push_finding(findings, make_finding(FINDING_CODES["DN_ATTRIBUTE_NOT_ALLOWED"], "high", "DN attribute is not in the policy allowlist", component.start, component.attribute), policy.max_findings, state)
            if key in sensitive or base in sensitive:
                severity = "high" if policy.block_sensitive_attributes else "medium"
                _push_finding(findings, make_finding(FINDING_CODES["DN_SENSITIVE_ATTRIBUTE"], severity, "DN attribute refers to a password, secret, token, or key attribute", component.start, component.attribute), policy.max_findings, state)
            if 0 in component.value_bytes:
                _push_finding(findings, make_finding(FINDING_CODES["DN_NUL_BYTE"], "critical", "DN value contains a NUL byte", component.value_start, component.attribute), policy.max_findings, state)
            if (component.value is not None and has_control_or_bidi(component.value)) or not component.valid_utf8:
                _push_finding(findings, make_finding(FINDING_CODES["DN_CONTROL_CHARACTER"], "high", "DN value contains a control character, bidirectional formatting character, or invalid UTF-8", component.value_start, component.attribute), policy.max_findings, state)
            if len(component.raw_value) > policy.max_dn_value_length:
                detail = {"length": len(component.raw_value), "maximum": policy.max_dn_value_length}
                _push_finding(findings, make_finding(FINDING_CODES["DN_VALUE_TOO_LONG"], "high", "DN value length exceeds policy budget", component.value_start, component.attribute, detail=detail), policy.max_findings, state)


def _empty_dn_metrics(length: int) -> DnMetrics:
    return DnMetrics(length=length, rdn_count=0, multivalued_rdns=0, max_components=0, hex_values=0)


def _finish_dn_audit(dn: Any, policy: Any, findings: List[Any], state: Dict[str, Any], parsed: Optional[ParsedDn]) -> DnAuditResult:
    capped = bool(state["capped"])
    safe = not capped and not any(finding.severity in BLOCKING_SEVERITIES for finding in findings)
    metrics = parsed.metrics if parsed is not None else _empty_dn_metrics(len(dn) if isinstance(dn, str) else 0)
    stats = Stats(
        findings_total=state["total"],
        findings_returned=len(findings),
        findings_capped=capped,
        suppressed_findings=state["suppressed"],
    )
    return DnAuditResult(
        safe=safe,
        findings=tuple(findings),
        metrics=metrics,
        policy=policy.name,
        stats=stats,
        canonical=parsed.canonical if parsed is not None else None,
    )


def audit_dn(dn: Any, policy: Any = None) -> DnAuditResult:
    """Audit a distinguished name and return an immutable fail-closed report."""
    resolved = resolve_policy(policy)
    findings: List[Any] = []
    state = {"capped": False, "total": 0, "suppressed": 0}
    if not isinstance(dn, str):
        _push_finding(findings, make_finding(FINDING_CODES["DN_SYNTAX"], "critical", "distinguished name must be a string"), resolved.max_findings, state)
        return _finish_dn_audit(dn, resolved, findings, state, None)
    try:
        parsed = parse_dn(dn)
    except LdapCageError as error:
        _push_finding(findings, make_finding(FINDING_CODES["DN_SYNTAX"], "critical", error.reason, error.offset), resolved.max_findings, state)
        return _finish_dn_audit(dn, resolved, findings, state, None)

    metrics = parsed.metrics
    if metrics.length > resolved.max_dn_length:
        _push_finding(findings, make_finding(FINDING_CODES["DN_TOO_LONG"], "high", "distinguished name length exceeds policy budget", detail={"length": metrics.length, "maximum": resolved.max_dn_length}), resolved.max_findings, state)
    if metrics.rdn_count > resolved.max_dn_rdns:
        _push_finding(findings, make_finding(FINDING_CODES["DN_TOO_MANY_RDNS"], "high", "distinguished name RDN count exceeds policy budget", detail={"rdn_count": metrics.rdn_count, "maximum": resolved.max_dn_rdns}), resolved.max_findings, state)
    if metrics.multivalued_rdns > resolved.max_dn_multivalued:
        _push_finding(findings, make_finding(FINDING_CODES["DN_TOO_MANY_MULTIVALUED"], "high", "too many multi-valued RDNs in distinguished name", detail={"count": metrics.multivalued_rdns, "maximum": resolved.max_dn_multivalued}), resolved.max_findings, state)
    if metrics.multivalued_rdns:
        severity = "low" if resolved.allow_multivalued_rdn else "high"
        _push_finding(findings, make_finding(FINDING_CODES["DN_MULTIVALUED_RDN"], severity, "multi-valued RDNs are valid but must be compared as unordered sets", detail={"count": metrics.multivalued_rdns}), resolved.max_findings, state)
    _audit_dn_attributes(parsed, resolved, findings, state)
    if resolved.base_dn is not None and not is_dn_within_base(dn, resolved.base_dn):
        _push_finding(findings, make_finding(FINDING_CODES["DN_OUTSIDE_BASE"], "critical", "distinguished name is outside the configured base subtree", detail={"base_dn": resolved.base_dn}), resolved.max_findings, state)
    return _finish_dn_audit(dn, resolved, findings, state, parsed)


def _first_blocking_finding(report: Any) -> Optional[Any]:
    for finding in report.findings:
        if finding.severity in BLOCKING_SEVERITIES:
            return finding
    return None


def validate_dn(dn: Any, policy: Any = None) -> bool:
    """Return True for an acceptable distinguished name or raise a typed error."""
    parse_dn(dn)
    report = audit_dn(dn, policy)
    if not report.safe:
        blocking = _first_blocking_finding(report)
        message = blocking.message if blocking is not None else "DN audit findings exceeded the finding budget"
        offset = blocking.offset if blocking is not None else None
        detail = blocking.as_dict() if blocking is not None else {"findings_capped": True}
        raise LdapCageError(DN_UNSAFE, message, detail, offset)
    return True


def is_safe_dn(dn: Any, policy: Any = None) -> bool:
    try:
        return audit_dn(dn, policy).safe
    except Exception:
        return False


def _normalize_component_input(component: Any, index: int) -> List[Tuple[Any, Any]]:
    if isinstance(component, Mapping):
        return list(component.items())
    if isinstance(component, (tuple, list)) and len(component) == 2 and not isinstance(component[0], (tuple, list, Mapping)):
        return [(component[0], component[1])]
    raise LdapCageError(DN_SYNTAX, "RDN component must be an attribute and value pair or mapping", {"index": index})


def _normalize_rdn_input(entry: Any, index: int) -> List[Tuple[Any, Any]]:
    if isinstance(entry, Mapping):
        pairs = list(entry.items())
    elif isinstance(entry, (tuple, list)):
        if len(entry) == 2 and isinstance(entry[0], str) and not isinstance(entry[1], (tuple, list, Mapping)):
            pairs = [(entry[0], entry[1])]
        else:
            pairs = []
            for component in entry:
                pairs.extend(_normalize_component_input(component, index))
    else:
        raise LdapCageError(DN_SYNTAX, "RDN must be a mapping or a sequence of attribute value pairs", {"index": index})
    if not pairs:
        raise LdapCageError(DN_SYNTAX, "RDN must contain at least one attribute value pair", {"index": index})
    return pairs


def _normalize_dn_value(raw_value: Any, attribute: str) -> str:
    if isinstance(raw_value, (bytes, bytearray, memoryview)):
        try:
            length = len(raw_value)
        except (TypeError, ValueError):
            raise LdapCageError(INPUT_TYPE, "DN byte value must be readable") from None
        if length == 0:
            raise LdapCageError(DN_SYNTAX, "DN values cannot be empty when using build_dn", {"attribute": attribute})
        if length > PARSER_INPUT_LIMIT:
            raise LdapCageError(INPUT_TOO_LARGE, "DN byte value exceeds the input limit", {"limit": PARSER_INPUT_LIMIT, "length": length})
        return escape_dn_bytes(bytes(raw_value))
    value = normalize_text_scalar(raw_value, "DN value")
    if value == "":
        raise LdapCageError(DN_SYNTAX, "DN values cannot be empty when using build_dn", {"attribute": attribute})
    return escape_dn_value(value)


def build_dn(rdns: Any, base_dn: Any = "") -> str:
    """Build a DN safely from RDN mappings or pairs plus an optional base DN."""
    if isinstance(rdns, (str, bytes)) or not isinstance(rdns, (list, tuple)):
        raise LdapCageError(DN_SYNTAX, "build_dn requires a sequence of RDN objects")
    parts = []
    for index, entry in enumerate(rdns):
        pairs = _normalize_rdn_input(entry, index)
        seen = set()
        rendered = []
        for attribute, raw_value in pairs:
            if not validate_attribute_type(attribute):
                raise LdapCageError(DN_SYNTAX, "RDN attribute type is invalid", {"index": index})
            key = canonicalize_attribute_type(attribute)
            if key in seen:
                raise LdapCageError(DN_SYNTAX, "multi-valued RDN cannot repeat an attribute type", {"attribute": attribute})
            seen.add(key)
            rendered.append(key + "=" + _normalize_dn_value(raw_value, attribute))
        parts.append("+".join(sorted(rendered)))
    base = ""
    if base_dn != "":
        assert_string(base_dn, "base_dn")
        base = parse_dn(base_dn).canonical
    if base:
        parts.append(base)
    output = ",".join(parts)
    parse_dn(output)
    return output
