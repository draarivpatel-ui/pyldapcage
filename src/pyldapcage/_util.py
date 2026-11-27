"""Shared validation, Unicode, and terminal-safety helpers."""

from __future__ import annotations

import math
import re
import unicodedata
from typing import Any, Optional, Tuple

from .errors import INPUT_TOO_LARGE, INPUT_TYPE, INVALID_UTF8, LdapCageError

_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_NUMERIC_OID_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)*$")
_DESCR_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]*$")
_OPTION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]*$")

# Canonical security aliases for widely deployed LDAP attribute types.
# Numeric OIDs and long descriptor aliases must not become policy bypasses.
_LDAP_ATTRIBUTE_TYPE_ALIASES = {
    "2.5.4.0": "objectclass",
    "2.5.4.3": "cn",
    "2.5.4.4": "sn",
    "2.5.4.6": "c",
    "2.5.4.7": "l",
    "2.5.4.8": "st",
    "2.5.4.9": "street",
    "2.5.4.10": "o",
    "2.5.4.11": "ou",
    "2.5.4.31": "member",
    "2.5.4.35": "userpassword",
    "2.5.4.49": "distinguishedname",
    "2.5.4.50": "uniquemember",
    "0.9.2342.19200300.100.1.1": "uid",
    "0.9.2342.19200300.100.1.3": "mail",
    "0.9.2342.19200300.100.1.25": "dc",
    "1.2.840.113556.1.4.35": "employeeid",
    "1.2.840.113556.1.4.90": "unicodepwd",
    "1.2.840.113556.1.4.125": "supplementalcredentials",
    "1.2.840.113556.1.4.221": "samaccountname",
    "1.2.840.113556.1.4.222": "memberof",
    "1.2.840.113556.1.4.656": "userprincipalname",
    "1.2.840.113556.1.8000.2554.50051.45980.28112.18903.35903.6685103.1224907.2.1": "ms-mcs-admpwd",
    "1.3.6.1.4.1.4203.1.3.4": "authpassword",
    "1.3.6.1.4.1.24552.500.1.1.1.13": "sshpublickey",
    "commonname": "cn",
    "surname": "sn",
    "countryname": "c",
    "localityname": "l",
    "stateorprovincename": "st",
    "streetaddress": "street",
    "organizationname": "o",
    "organizationalunitname": "ou",
    "userid": "uid",
    "rfc822mailbox": "mail",
    "domaincomponent": "dc",
}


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


def _canonicalize_type_name(name: Any) -> Optional[str]:
    if not validate_attribute_type(name):
        return None
    if name[0].isdigit():
        return canonicalize_numeric_oid(name)
    return name.lower()


def canonicalize_attribute_type(name: Any) -> Optional[str]:
    canonical = _canonicalize_type_name(name)
    if canonical is None:
        return None
    return _LDAP_ATTRIBUTE_TYPE_ALIASES.get(canonical, canonical)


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
    return _canonicalize_type_name(name)


def control_or_bidi_codepoint(character: str) -> bool:
    code = ord(character)
    if code < 0x20 or 0x7F <= code <= 0x9F:
        return True
    if code in (0x061C, 0x200E, 0x200F, 0x2028, 0x2029):
        return True
    if 0x202A <= code <= 0x202E:
        return True
    if 0x2066 <= code <= 0x2069:
        return True
    return unicodedata.category(character) in ("Cf", "Cs")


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


def copy_bytes_like(data: Any, name: str, limit: int) -> bytes:
    """Copy a bytes-like object only after byte length, format, and layout checks."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise LdapCageError(INPUT_TYPE, name + " must be bytes, bytearray, or memoryview", {"actual": type(data).__name__})
    if isinstance(data, memoryview):
        try:
            byte_length = data.nbytes
            item_format = data.format
            dimensions = data.ndim
            contiguous = data.c_contiguous
        except (TypeError, ValueError):
            raise LdapCageError(INPUT_TYPE, name + " must be a readable bytes-like object") from None
        if byte_length > limit:
            raise LdapCageError(INPUT_TOO_LARGE, "byte input exceeds the escaping input limit", {"limit": limit, "length": byte_length})
        if dimensions != 1 or not contiguous or item_format not in ("B", "b", "c"):
            raise LdapCageError(INPUT_TYPE, name + " must be a contiguous one-dimensional byte memoryview")
        try:
            return data.tobytes()
        except (TypeError, ValueError):
            raise LdapCageError(INPUT_TYPE, name + " must be a readable bytes-like object") from None
    try:
        byte_length = len(data)
    except (TypeError, ValueError):
        raise LdapCageError(INPUT_TYPE, name + " must be a readable bytes-like object") from None
    if byte_length > limit:
        raise LdapCageError(INPUT_TOO_LARGE, "byte input exceeds the escaping input limit", {"limit": limit, "length": byte_length})
    try:
        return bytes(data)
    except (TypeError, ValueError):
        raise LdapCageError(INPUT_TYPE, name + " must be a readable bytes-like object") from None


def bytes_to_hex(data: bytes) -> str:
    return data.hex()
