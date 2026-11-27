"""RFC 4515 filter parser, escaper, parameterized builder, and firewall."""

from __future__ import annotations

import hashlib
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from ._freeze import freeze_value
from ._util import (
    assert_string,
    attribute_base_name,
    canonicalize_attribute_name,
    canonicalize_matching_rule,
    copy_bytes_like,
    decode_utf8,
    has_control_or_bidi,
    is_hex_digit,
    normalize_text_scalar,
    utf8_bytes_permissive,
    utf8_bytes_strict,
    validate_attribute_description,
    validate_matching_rule,
)
from .errors import (
    FILTER_SYNTAX,
    FILTER_TEMPLATE,
    FILTER_UNSAFE,
    INPUT_TOO_LARGE,
    INPUT_TYPE,
    FINDING_CODES,
    BLOCKING_SEVERITIES,
    LdapCageError,
)
from .policy import resolve_policy
from .types import FilterAuditResult, FilterMetrics, FilterNode, ParsedFilter, Stats, make_finding

PARSER_INPUT_LIMIT = 1024 * 1024
USER_IDENTIFIER_ATTRIBUTES = frozenset((
    "uid",
    "samaccountname",
    "userprincipalname",
    "mail",
    "cn",
    "dn",
    "distinguishedname",
    "employeeid",
    "userid",
))


def _syntax(message: str, offset: int = 0, detail: Optional[Mapping[str, Any]] = None) -> LdapCageError:
    return LdapCageError(FILTER_SYNTAX, message, detail, offset)


def _validate_filter_input(filter_text: Any) -> str:
    assert_string(filter_text, "filter")
    if len(filter_text) > PARSER_INPUT_LIMIT:
        raise LdapCageError(INPUT_TOO_LARGE, "filter exceeds the parser input limit", {"limit": PARSER_INPUT_LIMIT, "length": len(filter_text)})
    return filter_text


def _validate_raw_escapes(text: str, absolute_offset: int) -> None:
    index = 0
    while index < len(text):
        character = text[index]
        if character == "\x00":
            raise _syntax("filter assertion contains an unescaped NUL character", absolute_offset + index)
        if character == "\\":
            if index + 2 >= len(text) or not is_hex_digit(text[index + 1]) or not is_hex_digit(text[index + 2]):
                raise _syntax("backslash in a filter value must be followed by two hexadecimal digits", absolute_offset + index)
            index += 3
            continue
        index += 1


def _decode_assertion_raw(raw: str) -> Tuple[bytes, bool, Optional[str]]:
    output = bytearray()
    index = 0
    while index < len(raw):
        character = raw[index]
        if character == "\\":
            output.append(int(raw[index + 1:index + 3], 16))
            index += 3
            continue
        output.extend(utf8_bytes_permissive(character))
        index += 1
    data = bytes(output)
    valid, value = decode_utf8(data)
    return data, valid, value


def _find_item_end(filter_text: str, position: int) -> int:
    index = position
    while index < len(filter_text):
        character = filter_text[index]
        if character == "\\":
            if index + 2 >= len(filter_text) or not is_hex_digit(filter_text[index + 1]) or not is_hex_digit(filter_text[index + 2]):
                raise _syntax("backslash in a filter value must be followed by two hexadecimal digits", index)
            index += 3
            continue
        if character == "(":
            raise _syntax("unescaped opening parenthesis inside a filter item", index)
        if character == ")":
            return index
        index += 1
    raise _syntax("filter item is missing its closing parenthesis", position)


def _parse_extensible_prefix(prefix: str, absolute_offset: int) -> Tuple[Optional[str], Optional[str], bool, Optional[str], Optional[str]]:
    if not prefix.endswith(":"):
        raise _syntax("extensible match is missing its final colon", absolute_offset)
    body = prefix[:-1]
    if not body:
        raise _syntax("extensible match requires an attribute or matching rule", absolute_offset)

    attribute: Optional[str] = None
    dn_attributes = False
    matching_rule: Optional[str] = None

    if body.startswith(":"):
        rest = body[1:].split(":")
        if rest and rest[0].lower() == "dn":
            dn_attributes = True
            rest = rest[1:]
        if len(rest) != 1 or not rest[0]:
            raise _syntax("extensible match without an attribute requires one matching rule", absolute_offset)
        matching_rule = rest[0]
    else:
        parts = body.split(":")
        attribute = parts[0]
        if not validate_attribute_description(attribute):
            raise _syntax("extensible match attribute name is invalid", absolute_offset)
        rest = parts[1:]
        if rest and rest[0].lower() == "dn":
            dn_attributes = True
            rest = rest[1:]
        if len(rest) > 1:
            raise _syntax("extensible match has too many colon separated parts", absolute_offset)
        if len(rest) == 1:
            if not rest[0]:
                raise _syntax("extensible match contains an empty matching rule", absolute_offset)
            matching_rule = rest[0]

    if matching_rule is not None and not validate_matching_rule(matching_rule):
        raise _syntax("extensible match matching rule is invalid", absolute_offset)
    attribute_key = canonicalize_attribute_name(attribute) if attribute is not None else None
    matching_rule_key = canonicalize_matching_rule(matching_rule) if matching_rule is not None else None
    return attribute, attribute_key, dn_attributes, matching_rule, matching_rule_key


def _decode_substring_parts(pieces: Sequence[str], absolute_offset: int) -> Tuple[Tuple[bytes, ...], Tuple[Optional[str], ...], bytes, bool, Optional[str]]:
    value_pieces: List[bytes] = []
    decoded_pieces: List[Optional[str]] = []
    all_bytes = bytearray()
    all_valid = True
    for piece in pieces:
        _validate_raw_escapes(piece, absolute_offset)
        data, valid, decoded = _decode_assertion_raw(piece)
        value_pieces.append(data)
        decoded_pieces.append(decoded)
        all_bytes.extend(data)
        if not valid:
            all_valid = False
    combined = bytes(all_bytes)
    if all_valid:
        valid, combined_text = decode_utf8(combined)
        if not valid:
            combined_text = None
            all_valid = False
    else:
        combined_text = None
    return tuple(value_pieces), tuple(decoded_pieces), combined, all_valid, combined_text


def _parse_item_content(filter_text: str, start: int, end: int) -> FilterNode:
    text = filter_text[start:end]
    if not text:
        raise _syntax("empty filter item", start)
    equals_index = text.find("=")
    if equals_index < 0:
        raise _syntax("filter item is missing an equality or match operator", start)
    before_equals = text[:equals_index]
    raw_value = text[equals_index + 1:]
    value_start = start + equals_index + 1

    if ":" in before_equals:
        attribute, attribute_key, dn_attributes, matching_rule, matching_rule_key = _parse_extensible_prefix(before_equals, start)
        _validate_raw_escapes(raw_value, value_start)
        if "*" in raw_value:
            raise _syntax("an unescaped asterisk is not valid in an extensible match assertion", value_start + raw_value.find("*"))
        data, valid, decoded = _decode_assertion_raw(raw_value)
        return FilterNode(
            type="extensible",
            start=start - 1,
            end=end + 1,
            attribute=attribute,
            attribute_key=attribute_key,
            operator=":=",
            raw_value=raw_value,
            value=decoded,
            valid_utf8=valid,
            value_bytes=data,
            value_start=value_start,
            value_end=end,
            dn_attributes=dn_attributes,
            matching_rule=matching_rule,
            matching_rule_key=matching_rule_key,
        )

    operator = "="
    attribute = before_equals
    if before_equals.endswith("~"):
        operator = "~="
        attribute = before_equals[:-1]
    elif before_equals.endswith(">"):
        operator = ">="
        attribute = before_equals[:-1]
    elif before_equals.endswith("<"):
        operator = "<="
        attribute = before_equals[:-1]
    if not attribute:
        raise _syntax("filter item is missing an attribute name", start)
    if not validate_attribute_description(attribute):
        raise _syntax("filter attribute name is invalid", start)
    attribute_key = canonicalize_attribute_name(attribute)
    _validate_raw_escapes(raw_value, value_start)

    if operator != "=" and "*" in raw_value:
        raise _syntax("an unescaped asterisk must be escaped in a comparison assertion", value_start + raw_value.find("*"))

    if operator == "=" and raw_value == "*":
        return FilterNode(
            type="presence",
            start=start - 1,
            end=end + 1,
            attribute=attribute,
            attribute_key=attribute_key,
            operator=operator,
            raw_value=raw_value,
            value="*",
            valid_utf8=True,
            value_bytes=b"*",
            value_start=value_start,
            value_end=end,
            wildcard_count=1,
        )

    if operator == "=" and "*" in raw_value:
        pieces = raw_value.split("*")
        for index in range(1, len(pieces) - 1):
            if pieces[index] == "":
                raise _syntax("substring filter contains consecutive wildcards", value_start)
        value_pieces, decoded_pieces, data, valid, combined_text = _decode_substring_parts(pieces, value_start)
        initial = decoded_pieces[0] if pieces[0] != "" else None
        final = decoded_pieces[-1] if pieces[-1] != "" else None
        middle = tuple(decoded_pieces[1:-1])
        return FilterNode(
            type="substring",
            start=start - 1,
            end=end + 1,
            attribute=attribute,
            attribute_key=attribute_key,
            operator=operator,
            raw_value=raw_value,
            value=combined_text,
            valid_utf8=valid,
            value_bytes=data,
            value_start=value_start,
            value_end=end,
            wildcard_count=len(pieces) - 1,
            initial=initial,
            middle=middle,
            final=final,
            value_pieces=value_pieces,
            decoded_pieces=decoded_pieces,
        )

    data, valid, decoded = _decode_assertion_raw(raw_value)
    node_type = "equality"
    if operator == "~=":
        node_type = "approximate"
    elif operator == ">=":
        node_type = "greater_or_equal"
    elif operator == "<=":
        node_type = "less_or_equal"
    return FilterNode(
        type=node_type,
        start=start - 1,
        end=end + 1,
        attribute=attribute,
        attribute_key=attribute_key,
        operator=operator,
        raw_value=raw_value,
        value=decoded,
        valid_utf8=valid,
        value_bytes=data,
        value_start=value_start,
        value_end=end,
    )


def _complete_logical_node(frame: Dict[str, Any], end: int) -> FilterNode:
    if frame["type"] in ("and", "or") and not frame["children"]:
        raise _syntax("logical filter requires at least one child filter", frame["start"])
    return FilterNode(type=frame["type"], start=frame["start"], end=end + 1, children=tuple(frame["children"]))


def parse_filter(filter_text: Any) -> ParsedFilter:
    """Parse an RFC 4515 search filter with an explicit iterative stack."""
    filter_text = _validate_filter_input(filter_text)
    if not filter_text:
        raise _syntax("filter is empty", 0)

    position = 0
    stack: List[Dict[str, Any]] = []
    root: Optional[FilterNode] = None

    def attach_completed(node: FilterNode) -> None:
        nonlocal position, root
        completed = node
        while True:
            if not stack:
                if root is not None:
                    raise _syntax("filter contains more than one root expression", completed.start)
                root = completed
                return
            frame = stack[-1]
            if frame["type"] == "not":
                frame["children"].append(completed)
                if position >= len(filter_text) or filter_text[position] != ")":
                    raise _syntax("negation filter must contain exactly one child filter", frame["start"])
                position += 1
                stack.pop()
                completed = _complete_logical_node(frame, position - 1)
                continue
            frame["children"].append(completed)
            if position < len(filter_text) and filter_text[position] == "(":
                return
            if position < len(filter_text) and filter_text[position] == ")":
                position += 1
                stack.pop()
                completed = _complete_logical_node(frame, position - 1)
                continue
            raise _syntax("logical filter child must be a complete parenthesized filter", position)

    while position < len(filter_text):
        if filter_text[position] != "(":
            raise _syntax("expected an opening parenthesis", position)
        open_position = position
        position += 1
        if position >= len(filter_text):
            raise _syntax("filter ends after an opening parenthesis", open_position)
        operator = filter_text[position]
        if operator in "&|":
            stack.append({"type": "and" if operator == "&" else "or", "children": [], "start": open_position})
            position += 1
            if position >= len(filter_text) or filter_text[position] != "(":
                raise _syntax("logical operator must be followed by a parenthesized child filter", position)
            continue
        if operator == "!":
            stack.append({"type": "not", "children": [], "start": open_position})
            position += 1
            if position >= len(filter_text) or filter_text[position] != "(":
                raise _syntax("negation operator must be followed by one parenthesized child filter", position)
            continue
        item_start = position
        item_end = _find_item_end(filter_text, item_start)
        item = _parse_item_content(filter_text, item_start, item_end)
        position = item_end + 1
        attach_completed(item)

    if stack:
        raise _syntax("filter has unclosed parentheses", stack[-1]["start"])
    if root is None:
        raise _syntax("filter is empty", 0)

    length = len(filter_text)
    depth = 0
    clauses = 0
    wildcards = 0
    extensible_matches = 0
    presence_filters = 0
    substring_filters = 0
    comparisons = 0
    work = [(root, 1)]
    while work:
        node, node_depth = work.pop()
        depth = max(depth, node_depth)
        if node.type in ("and", "or", "not"):
            for child in node.children:
                work.append((child, node_depth + 1))
            continue
        clauses += 1
        if node.type == "extensible":
            extensible_matches += 1
        elif node.type == "presence":
            presence_filters += 1
        elif node.type == "substring":
            substring_filters += 1
        else:
            comparisons += 1
        wildcards += node.wildcard_count

    metrics = FilterMetrics(
        length=length,
        depth=depth,
        clauses=clauses,
        wildcards=wildcards,
        extensible_matches=extensible_matches,
        presence_filters=presence_filters,
        substring_filters=substring_filters,
        comparisons=comparisons,
    )
    return ParsedFilter(source=filter_text, root=root, metrics=metrics)


def escape_filter_bytes(data: Any) -> str:
    """Escape bytes as an RFC 4515 assertion value using uppercase hex."""
    copied = copy_bytes_like(data, "data", PARSER_INPUT_LIMIT)
    output = []
    for byte in copied:
        mandatory = byte in (0x00, 0x28, 0x29, 0x2A, 0x5C)
        unsafe = byte < 0x20 or byte >= 0x7F
        if mandatory or unsafe:
            output.append("\\" + format(byte, "02X"))
        else:
            output.append(chr(byte))
    return "".join(output)


def escape_filter_value(value: Any) -> str:
    """Escape a text value for exact safe use inside an RFC 4515 assertion."""
    assert_string(value, "value")
    return escape_filter_bytes(utf8_bytes_strict(value, "value"))


def _sentinel_value_ranges(root: FilterNode) -> Tuple[Tuple[int, int], ...]:
    ranges = []
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type in ("and", "or", "not"):
            stack.extend(node.children)
        elif node.value_start is not None and node.value_end is not None:
            ranges.append((node.value_start, node.value_end))
    return tuple(ranges)


def _normalize_parameter(value: Any, name: str) -> str:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return escape_filter_bytes(value)
    return escape_filter_value(normalize_text_scalar(value, name))


def _render_parameterized_filter(parts: Sequence[str], values: Sequence[Any], origin: str) -> str:
    if len(parts) != len(values) + 1:
        raise LdapCageError(FILTER_TEMPLATE, origin + " template parts and values do not line up")
    for part in parts:
        assert_string(part, "template part")

    sentinels = ["xldapcageparameter" + str(index) + "x" for index in range(len(values))]
    insertion_positions = []
    cursor = len(parts[0])
    for index, sentinel in enumerate(sentinels):
        insertion_positions.append(cursor)
        cursor += len(sentinel) + len(parts[index + 1])

    candidate = parts[0]
    for index, sentinel in enumerate(sentinels):
        candidate += sentinel + parts[index + 1]
    try:
        parsed = parse_filter(candidate)
    except LdapCageError as error:
        raise LdapCageError(
            FILTER_TEMPLATE,
            origin + " template does not form a valid RFC 4515 filter before values are inserted",
            {"message": error.reason, "offset": error.offset},
        ) from None

    ranges = _sentinel_value_ranges(parsed.root)
    for position, sentinel in zip(insertion_positions, sentinels):
        in_value = any(position >= start and position + len(sentinel) <= end for start, end in ranges)
        if not in_value:
            raise LdapCageError(FILTER_TEMPLATE, origin + " interpolation is outside an assertion value position", offset=position)

    output = parts[0]
    for index, value in enumerate(values):
        output += _normalize_parameter(value, origin + " value " + str(index))
        output += parts[index + 1]
    parse_filter(output)
    return output


def build_filter(template: Any, params: Any) -> str:
    """Build a safe parameterized LDAP filter.

    Placeholders use ``{name}`` and are accepted only inside assertion-value
    positions after the static template has been parsed with sentinel values.
    """
    assert_string(template, "template")
    if not isinstance(params, Mapping):
        raise LdapCageError(FILTER_TEMPLATE, "build_filter requires a parameter mapping")
    parts: List[str] = []
    names: List[str] = []
    cursor = 0
    while cursor < len(template):
        open_index = template.find("{", cursor)
        close_before_open = template.find("}", cursor)
        if close_before_open >= 0 and (open_index < 0 or close_before_open < open_index):
            raise LdapCageError(FILTER_TEMPLATE, "build_filter template contains an unmatched closing brace", offset=close_before_open)
        if open_index < 0:
            parts.append(template[cursor:])
            break
        close_index = template.find("}", open_index + 1)
        if close_index < 0:
            raise LdapCageError(FILTER_TEMPLATE, "build_filter template contains an unmatched opening brace", offset=open_index)
        name = template[open_index + 1:close_index]
        if not name or len(name) > 64 or not name[0].isalpha() or not all(character.isalnum() or character == "_" for character in name):
            raise LdapCageError(FILTER_TEMPLATE, "build_filter placeholder names must be alphanumeric with underscores", offset=open_index)
        parts.append(template[cursor:open_index])
        names.append(name)
        cursor = close_index + 1
        if cursor == len(template):
            parts.append("")
            break
    if not parts:
        parts.append(template)
    if not names:
        for key in params:
            raise LdapCageError(FILTER_TEMPLATE, "build_filter parameter is not used by the template", {"name": str(key)})
        parse_filter(template)
        return template

    values = []
    seen = set()
    for name in names:
        if name not in params:
            raise LdapCageError(FILTER_TEMPLATE, "build_filter parameter is missing", {"name": name})
        values.append(params[name])
        seen.add(name)
    for key in params:
        if key not in seen:
            raise LdapCageError(FILTER_TEMPLATE, "build_filter parameter is not used by the template", {"name": str(key)})
    return _render_parameterized_filter(parts, values, "build_filter")


def _push_finding(findings: List[Any], finding: Any, max_findings: int, state: Dict[str, Any]) -> None:
    state["total"] += 1
    if len(findings) < max_findings:
        findings.append(finding)
    else:
        state["capped"] = True
        state["suppressed"] += 1


def _policy_set(policy: Any, key: str) -> frozenset:
    value = getattr(policy, key)
    return frozenset(value or ())


def _audit_attributes(node: FilterNode, policy: Any, findings: List[Any], state: Dict[str, Any]) -> None:
    attribute = node.attribute
    if attribute is None:
        return
    key = node.attribute_key or canonicalize_attribute_name(attribute)
    base = attribute_base_name(attribute)
    denied = _policy_set(policy, "denied_attributes")
    allowed_value = policy.allowed_attributes
    allowed = None if allowed_value is None else frozenset(allowed_value)
    if key in denied or base in denied:
        _push_finding(findings, make_finding(FINDING_CODES["FILTER_ATTRIBUTE_DENIED"], "critical", "attribute is denied by policy", node.start, attribute), policy.max_findings, state)
    if allowed is not None and key not in allowed and base not in allowed:
        _push_finding(findings, make_finding(FINDING_CODES["FILTER_ATTRIBUTE_NOT_ALLOWED"], "high", "attribute is not in the policy allowlist", node.start, attribute), policy.max_findings, state)
    sensitive = _policy_set(policy, "sensitive_attributes")
    if key in sensitive or base in sensitive:
        severity = "high" if policy.block_sensitive_attributes else "medium"
        if node.type == "presence":
            severity = "critical"
        _push_finding(findings, make_finding(FINDING_CODES["FILTER_SENSITIVE_ATTRIBUTE"], severity, "filter references a password, secret, token, or key attribute", node.start, attribute), policy.max_findings, state)


def _audit_value_safety(node: FilterNode, policy: Any, findings: List[Any], state: Dict[str, Any]) -> None:
    if 0 in node.value_bytes:
        _push_finding(findings, make_finding(FINDING_CODES["FILTER_NUL_BYTE"], "critical", "filter assertion contains a NUL byte", node.value_start, node.attribute), policy.max_findings, state)
    if node.value is not None and has_control_or_bidi(node.value):
        _push_finding(findings, make_finding(FINDING_CODES["FILTER_CONTROL_CHARACTER"], "medium", "filter assertion contains a control or bidirectional formatting character", node.value_start, node.attribute), policy.max_findings, state)
    elif not node.valid_utf8:
        _push_finding(findings, make_finding(FINDING_CODES["FILTER_CONTROL_CHARACTER"], "medium", "filter assertion is not valid UTF-8 and may be interpreted inconsistently", node.value_start, node.attribute), policy.max_findings, state)


def _audit_wildcard_use(node: FilterNode, policy: Any, findings: List[Any], state: Dict[str, Any]) -> None:
    if node.type == "presence":
        base = attribute_base_name(node.attribute)
        if base == "objectclass":
            _push_finding(findings, make_finding(FINDING_CODES["FILTER_TAUTOLOGY"], "critical", "objectClass presence is a directory-wide tautology", node.start, node.attribute), policy.max_findings, state)
        elif base in USER_IDENTIFIER_ATTRIBUTES:
            severity = "high" if policy.block_wildcard_only else "medium"
            _push_finding(findings, make_finding(FINDING_CODES["FILTER_WILDCARD_ONLY"], severity, "presence-only identity filter can be used as wildcard-only authentication or account enumeration", node.start, node.attribute), policy.max_findings, state)
        return
    if node.type != "substring":
        return
    if node.raw_value.startswith("*") and not policy.allow_leading_wildcard:
        _push_finding(findings, make_finding(FINDING_CODES["FILTER_LEADING_WILDCARD"], "high", "leading wildcard disables normal LDAP index use and is a common blind extraction primitive", node.value_start, node.attribute), policy.max_findings, state)
    sensitive = _policy_set(policy, "sensitive_attributes")
    base = attribute_base_name(node.attribute)
    sensitive_target = node.attribute_key in sensitive or base in sensitive
    nonempty_lengths = [len(piece) for piece in node.value_pieces if piece]
    short_pieces = sum(1 for length in nonempty_lengths if length <= 2)
    total_bytes = sum(nonempty_lengths)
    if sensitive_target and node.wildcard_count > 0:
        _push_finding(findings, make_finding(FINDING_CODES["FILTER_BLIND_EXFILTRATION"], "critical", "wildcard probing of a sensitive attribute resembles blind LDAP exfiltration", node.value_start, node.attribute), policy.max_findings, state)
    elif (node.wildcard_count >= 2 and short_pieces >= 2) or (node.wildcard_count > 0 and 0 < total_bytes <= 2):
        _push_finding(findings, make_finding(FINDING_CODES["FILTER_BLIND_EXFILTRATION"], "high", "substring wildcard pattern resembles incremental blind LDAP exfiltration", node.value_start, node.attribute), policy.max_findings, state)


def _audit_extensible(node: FilterNode, policy: Any, findings: List[Any], state: Dict[str, Any]) -> None:
    if not policy.allow_extensible_match:
        _push_finding(findings, make_finding(FINDING_CODES["FILTER_EXTENSIBLE_MATCH_DENIED"], "high", "extensible match is disabled by policy", node.start, node.attribute), policy.max_findings, state)
    if node.dn_attributes and not policy.allow_dn_attributes:
        _push_finding(findings, make_finding(FINDING_CODES["FILTER_DN_MATCHING_DENIED"], "high", ":dn: extensible matching is disabled by policy", node.start, node.attribute), policy.max_findings, state)
    if node.attribute is None:
        denied = _policy_set(policy, "denied_attributes")
        if denied:
            _push_finding(findings, make_finding(FINDING_CODES["FILTER_ATTRIBUTE_DENIED"], "critical", "attribute-less extensible match can probe attributes denied by policy", node.start), policy.max_findings, state)
        allowed_value = policy.allowed_attributes
        if allowed_value is not None:
            _push_finding(findings, make_finding(FINDING_CODES["FILTER_ATTRIBUTE_NOT_ALLOWED"], "high", "attribute-less extensible match is outside every attribute allowlist", node.start), policy.max_findings, state)
        sensitive = _policy_set(policy, "sensitive_attributes")
        if sensitive:
            severity = "high" if policy.block_sensitive_attributes else "medium"
            _push_finding(findings, make_finding(FINDING_CODES["FILTER_SENSITIVE_ATTRIBUTE"], severity, "attribute-less extensible match can probe sensitive attributes", node.start), policy.max_findings, state)
    if node.matching_rule_key:
        denied_rules = frozenset(policy.denied_matching_rules)
        allowed_rules = None if policy.allowed_matching_rules is None else frozenset(policy.allowed_matching_rules)
        detail = {"matching_rule": node.matching_rule_key}
        if node.matching_rule_key in denied_rules:
            _push_finding(findings, make_finding(FINDING_CODES["FILTER_DANGEROUS_MATCHING_RULE"], "high", "matching rule is denied because it can cause directory-wide chain evaluation or excessive work", node.start, node.attribute, detail=detail), policy.max_findings, state)
        if allowed_rules is not None and node.matching_rule_key not in allowed_rules:
            _push_finding(findings, make_finding(FINDING_CODES["FILTER_MATCHING_RULE_NOT_ALLOWED"], "high", "matching rule is not in the policy allowlist", node.start, node.attribute, detail=detail), policy.max_findings, state)


def _is_objectclass_presence(node: FilterNode) -> bool:
    return node.type == "presence" and attribute_base_name(node.attribute) == "objectclass"


def _shape_update(digest: Any, value: Any) -> None:
    if value is None:
        digest.update(b"N;")
        return
    if type(value) is bool:
        digest.update(b"T;" if value else b"F;")
        return
    if type(value) is int:
        digest.update(b"I" + str(value).encode("ascii") + b";")
        return
    if isinstance(value, str):
        data = value.encode("utf-8", "surrogatepass")
        digest.update(b"S" + str(len(data)).encode("ascii") + b":" + data)
        return
    data = bytes(value)
    digest.update(b"B" + str(len(data)).encode("ascii") + b":" + data)


def _leaf_shape_digest(node: FilterNode) -> bytes:
    digest = hashlib.sha256()
    if node.type == "substring":
        for value in (node.type, node.attribute_key, node.operator, len(node.value_pieces)):
            _shape_update(digest, value)
        for piece in node.value_pieces:
            _shape_update(digest, piece)
    else:
        for value in (node.type, node.attribute_key, node.operator, node.value_bytes, node.dn_attributes, node.matching_rule_key):
            _shape_update(digest, value)
    return digest.digest()


def _logical_shape_digest(node: FilterNode, child_shapes: Sequence[bytes]) -> bytes:
    digest = hashlib.sha256()
    for value in (node.type, len(child_shapes)):
        _shape_update(digest, value)
    for child_shape in child_shapes:
        _shape_update(digest, child_shape)
    return digest.digest()


def _compute_security_shapes(root: FilterNode) -> Dict[int, bytes]:
    """Compute structural complement fingerprints once, bottom-up and iteratively."""
    shapes: Dict[int, bytes] = {}
    work = [(root, False)]
    while work:
        node, expanded = work.pop()
        if node.type not in ("and", "or", "not"):
            shapes[id(node)] = _leaf_shape_digest(node)
            continue
        if not expanded:
            work.append((node, True))
            work.extend((child, False) for child in reversed(node.children))
            continue
        child_shapes = tuple(shapes[id(child)] for child in node.children)
        shapes[id(node)] = _logical_shape_digest(node, child_shapes)
    return shapes


def _audit_or_complements(node: FilterNode, security_shapes: Dict[int, bytes], policy: Any, findings: List[Any], state: Dict[str, Any]) -> None:
    direct_shapes = []
    negated_shapes = []
    negated_count = 0
    for child in node.children:
        direct_shapes.append(security_shapes[id(child)])
        if child.type == "not" and len(child.children) == 1:
            negated_count += 1
            negated_shapes.append(security_shapes[id(child.children[0])])
    complement = any(shape in direct_shapes for shape in negated_shapes)
    if complement:
        _push_finding(findings, make_finding(FINDING_CODES["FILTER_TAUTOLOGY"], "critical", "OR expression contains a positive and negated complement pair", node.start), policy.max_findings, state)
    elif negated_count:
        _push_finding(findings, make_finding(FINDING_CODES["FILTER_OR_BROADENS_SCOPE"], "medium", "OR expression with a negated branch can hide broad complement logic", node.start), policy.max_findings, state)


def _audit_logical_shapes(node: FilterNode, security_shapes: Dict[int, bytes], policy: Any, findings: List[Any], state: Dict[str, Any]) -> None:
    if not policy.block_tautologies:
        return
    if node.type == "or":
        if any(_is_objectclass_presence(child) for child in node.children):
            _push_finding(findings, make_finding(FINDING_CODES["FILTER_TAUTOLOGY"], "critical", "OR branch contains an objectClass presence tautology", node.start), policy.max_findings, state)
        _audit_or_complements(node, security_shapes, policy, findings, state)
        presence_count = sum(1 for child in node.children if child.type == "presence")
        if presence_count:
            severity = "high" if presence_count == len(node.children) else "medium"
            _push_finding(findings, make_finding(FINDING_CODES["FILTER_OR_BROADENS_SCOPE"], severity, "OR expression with a presence branch broadens the result set", node.start), policy.max_findings, state)
    if node.type == "not" and len(node.children) == 1 and _is_objectclass_presence(node.children[0]):
        _push_finding(findings, make_finding(FINDING_CODES["FILTER_NEGATED_TAUTOLOGY"], "high", "negated objectClass presence is a negated tautology and usually indicates injected or generated filter logic", node.start), policy.max_findings, state)


def _empty_filter_metrics(length: int) -> FilterMetrics:
    return FilterMetrics(length=length, depth=0, clauses=0, wildcards=0, extensible_matches=0, presence_filters=0, substring_filters=0, comparisons=0)


def _finish_filter_audit(filter_text: Any, policy: Any, findings: List[Any], state: Dict[str, Any], parsed: Optional[ParsedFilter]) -> FilterAuditResult:
    capped = bool(state["capped"])
    safe = not capped and not any(finding.severity in BLOCKING_SEVERITIES for finding in findings)
    metrics = parsed.metrics if parsed is not None else _empty_filter_metrics(len(filter_text) if isinstance(filter_text, str) else 0)
    stats = Stats(
        findings_total=state["total"],
        findings_returned=len(findings),
        findings_capped=capped,
        suppressed_findings=state["suppressed"],
    )
    return FilterAuditResult(safe=safe, findings=tuple(findings), metrics=metrics, policy=policy.name, stats=stats)


def audit_filter(filter_text: Any, policy: Any = None) -> FilterAuditResult:
    """Audit an RFC 4515 filter and return an immutable fail-closed report."""
    resolved = resolve_policy(policy)
    findings: List[Any] = []
    state = {"capped": False, "total": 0, "suppressed": 0}
    if not isinstance(filter_text, str):
        _push_finding(findings, make_finding(FINDING_CODES["FILTER_SYNTAX"], "critical", "filter must be a string"), resolved.max_findings, state)
        return _finish_filter_audit(filter_text, resolved, findings, state, None)
    try:
        parsed = parse_filter(filter_text)
    except LdapCageError as error:
        _push_finding(findings, make_finding(FINDING_CODES["FILTER_SYNTAX"], "critical", error.reason, error.offset), resolved.max_findings, state)
        return _finish_filter_audit(filter_text, resolved, findings, state, None)

    metrics = parsed.metrics
    if metrics.length > resolved.max_length:
        _push_finding(findings, make_finding(FINDING_CODES["FILTER_TOO_LONG"], "high", "filter length exceeds policy budget", detail={"length": metrics.length, "maximum": resolved.max_length}), resolved.max_findings, state)
    if metrics.depth > resolved.max_depth:
        _push_finding(findings, make_finding(FINDING_CODES["FILTER_TOO_DEEP"], "high", "filter nesting depth exceeds policy budget", detail={"depth": metrics.depth, "maximum": resolved.max_depth}), resolved.max_findings, state)
    if metrics.clauses > resolved.max_clauses:
        _push_finding(findings, make_finding(FINDING_CODES["FILTER_TOO_MANY_CLAUSES"], "high", "filter clause count exceeds policy budget", detail={"clauses": metrics.clauses, "maximum": resolved.max_clauses}), resolved.max_findings, state)
    if metrics.wildcards > resolved.max_wildcards:
        _push_finding(findings, make_finding(FINDING_CODES["FILTER_TOO_MANY_WILDCARDS"], "high", "filter wildcard count exceeds policy budget", detail={"wildcards": metrics.wildcards, "maximum": resolved.max_wildcards}), resolved.max_findings, state)

    security_shapes = _compute_security_shapes(parsed.root) if resolved.block_tautologies else {}
    work = [parsed.root]
    while work:
        node = work.pop()
        if node.type in ("and", "or", "not"):
            _audit_logical_shapes(node, security_shapes, resolved, findings, state)
            work.extend(node.children)
            continue
        _audit_attributes(node, resolved, findings, state)
        _audit_value_safety(node, resolved, findings, state)
        _audit_wildcard_use(node, resolved, findings, state)
        if node.type == "extensible":
            _audit_extensible(node, resolved, findings, state)
    return _finish_filter_audit(filter_text, resolved, findings, state, parsed)


def _first_blocking_finding(report: Any) -> Optional[Any]:
    for finding in report.findings:
        if finding.severity in BLOCKING_SEVERITIES:
            return finding
    return None


def validate_filter(filter_text: Any, policy: Any = None) -> bool:
    """Return True for an acceptable filter or raise a typed error."""
    parse_filter(filter_text)
    report = audit_filter(filter_text, policy)
    if not report.safe:
        blocking = _first_blocking_finding(report)
        message = blocking.message if blocking is not None else "filter audit findings exceeded the finding budget"
        offset = blocking.offset if blocking is not None else None
        detail = blocking.as_dict() if blocking is not None else {"findings_capped": True}
        raise LdapCageError(FILTER_UNSAFE, message, detail, offset)
    return True


def assert_safe_filter(filter_text: Any, policy: Any = None) -> bool:
    return validate_filter(filter_text, policy)


def is_safe_filter(filter_text: Any, policy: Any = None) -> bool:
    try:
        return audit_filter(filter_text, policy).safe
    except Exception:
        return False
