"""Shared validation, Unicode, and terminal-safety helpers."""

from __future__ import annotations

import math
import re
from typing import Any, Optional, Tuple

from .errors import INPUT_TYPE, INVALID_UTF8, LdapCageError

_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_NUMERIC_OID_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)*$")
_DESCR_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]*$")
_OPTION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]*$")


def assert_string(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise LdapCageError(INPUT_TYPE, name + " must be a string", {"expected": "str", "actual": type(value).__name__})
    return value


def utf8_bytes_strict(value: str, name: str) -> bytes:
    try:
        return value.encode("utf-8", "strict")
    except UnicodeEncodeError:
        raise LdapCageError(INVALID_UTF8, name + " contains an unpaired surrogate") from None


def utf8_bytes_permissive(value: str) -> bytes:
    """Encode even unpaired surrogates so parsers can mark invalid UTF-8 bytes."""
    return value.encode("utf-8", "surrogatepass")


def decode_utf8(data: bytes) -> Tuple[bool, Optional[str]]:
    try:
        return True, data.decode("utf-8", "strict")
    except UnicodeDecodeError:
        return False, None


def is_hex_digit(character: str) -> bool:
    return character in _HEX_DIGITS


def _strip_leading_zeros(text: str) -> str:
    stripped = text.lstrip("0")
    return stripped if stripped else "0"


def canonicalize_numeric_oid(oid: Any) -> Optional[str]:
    """Canonicalize a numeric OID, accepting leading zeros to prevent bypasses."""
    if not isinstance(oid, str) or not oid or len(oid) > 512 or not _NUMERIC_OID_RE.match(oid):
        return None
    pieces = [_strip_leading_zeros(part) for part in oid.split(".")]
    if len(pieces) < 2:
        return None
    if any(len(part) > 30 for part in pieces):
        return None
    first = int(pieces[0])
    second = int(pieces[1])
    if first > 2:
        return None
    if first in (0, 1) and second > 39:
        return None
    return ".".join(pieces)


def is_numeric_oid(text: Any) -> bool:
    return canonicalize_numeric_oid(text) is not None


def validate_attribute_type(name: Any) -> bool:
    if not isinstance(name, str) or not name or len(name) > 256:
        return False
    if name[0].isdigit():
        return canonicalize_numeric_oid(name) is not None
    return _DESCR_RE.match(name) is not None


def validate_attribute_description(name: Any) -> bool:
    if not isinstance(name, str) or not name or len(name) > 512:
        return False
    parts = name.split(";")
    if not validate_attribute_type(parts[0]):
        return False
    for option in parts[1:]:
        if _OPTION_RE.match(option) is None:
            return False
    return True


def canonicalize_attribute_type(name: Any) -> Optional[str]:
    if not validate_attribute_type(name):
        return None
    if name[0].isdigit():
        return canonicalize_numeric_oid(name)
    return name.lower()


def canonicalize_attribute_name(name: Any) -> Optional[str]:
    if not validate_attribute_description(name):
        return None
    parts = name.split(";")
    base = canonicalize_attribute_type(parts[0])
    if base is None:
        return None
    if len(parts) == 1:
        return base
    return base + ";" + ";".join(part.lower() for part in parts[1:])


def attribute_base_name(name: Any) -> Optional[str]:
    canonical = canonicalize_attribute_name(name)
    if canonical is None:
        return None
    return canonical.split(";", 1)[0]


def validate_matching_rule(name: Any) -> bool:
    return validate_attribute_type(name)


def canonicalize_matching_rule(name: Any) -> Optional[str]:
    return canonicalize_attribute_type(name)


def control_or_bidi_codepoint(character: str) -> bool:
    code = ord(character)
    if code < 0x20 or 0x7F <= code <= 0x9F:
        return True
    if code in (0x061C, 0x200E, 0x200F):
        return True
    if 0x202A <= code <= 0x202E:
        return True
    if 0x2066 <= code <= 0x2069:
        return True
    return False


def has_control_or_bidi(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    return any(control_or_bidi_codepoint(character) for character in value)


def neutralize_terminal(value: Any) -> str:
    """Return single-line output that cannot carry ANSI, control, or bidi effects."""
    text = str(value)
    output = []
    for character in text:
        code = ord(character)
        if control_or_bidi_codepoint(character):
            if code <= 0xFF:
                output.append("\\x" + format(code, "02X"))
            elif code <= 0xFFFF:
                output.append("\\u" + format(code, "04X"))
            else:
                output.append("\\U" + format(code, "08X"))
        else:
            output.append(character)
    return "".join(output)


def normalize_text_scalar(value: Any, name: str) -> str:
    if isinstance(value, str):
        return value
    if type(value) is bool:
        return "true" if value else "false"
    if type(value) is int:
        return str(value)
    if type(value) is float and math.isfinite(value):
        return repr(value)
    raise LdapCageError(INPUT_TYPE, name + " must be a string, finite number, or boolean", {"actual": type(value).__name__})


def bytes_to_hex(data: bytes) -> str:
    return data.hex()
