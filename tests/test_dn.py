from __future__ import annotations

import unittest

from pyldapcage import DN_SYNTAX, INPUT_TYPE, LdapCageError, audit_dn, build_dn, escape_dn_bytes, escape_dn_value, is_dn_within_base, parse_dn, validate_dn
from helpers import add_cases, codes


def expected_dn_ascii(byte):
    ch = chr(byte)
    if byte == 0 or byte < 0x20 or byte >= 0x7F:
        return "\\" + format(byte, "02X")
    if ch in (",", "+", '"', "\\", "<", ">", ";", "="):
        return "\\" + ch
    if ch == " ":
        return "\\ "
    if ch == "#":
        return "\\#"
    return ch


class DnEscapeAsciiMatrix(unittest.TestCase):
    pass


def make_dn_ascii_case(byte, index):
    def test(self):
        self.assertEqual(escape_dn_bytes(bytes([byte])), expected_dn_ascii(byte))
        self.assertEqual(escape_dn_value(chr(byte)), expected_dn_ascii(byte))
    return test


add_cases(DnEscapeAsciiMatrix, "ascii", list(range(128)), make_dn_ascii_case)


DN_ESCAPE_CASES = [
    ("plain", "plain"),
    (" Alice", "\\ Alice"),
    ("Alice ", "Alice\\ "),
    (" Alice ", "\\ Alice\\ "),
    ("#hash", "\\#hash"),
    ("a#hash", "a#hash"),
    ("a,b", "a\\,b"),
    ("a+b", "a\\+b"),
    ('a"b', "a\\\"b"),
    ("a\\b", "a\\\\b"),
    ("a<b", "a\\<b"),
    ("a>b", "a\\>b"),
    ("a;b", "a\\;b"),
    ("a=b", "a\\=b"),
    ("a\x00b", "a\\00b"),
    ("a\x1fb", "a\\1Fb"),
    ("a\x7fb", "a\\7Fb"),
    ("caf\u00e9", "caf\\C3\\A9"),
    ("😀", "\\F0\\9F\\98\\80"),
    ("", ""),
]


class DnEscapeValues(unittest.TestCase):
    pass


def make_dn_escape_case(case, index):
    value, expected = case
    def test(self):
        self.assertEqual(escape_dn_value(value), expected)
    return test


add_cases(DnEscapeValues, "escape", DN_ESCAPE_CASES, make_dn_escape_case)


VALID_DNS = [
    "",
    "cn=alice",
    "uid=alice,ou=users,dc=example,dc=com",
    "cn=,dc=x",
    "cn=a+uid=b,ou=x",
    "uid=b+cn=a,ou=x",
    "CN=a+UID=b,OU=x",
    "cn=\\ Alice\\ ,dc=x",
    "cn=\\#hash,dc=x",
    "cn=a\\2Cb,dc=x",
    "cn=a\\20b,dc=x",
    "cn=a\\,b,dc=x",
    "cn=a\\+b,dc=x",
    "cn=a\\=b,dc=x",
    "cn=a\\;b,dc=x",
    "cn=a\\<b\\>,dc=x",
    "cn=a\\\"b,dc=x",
    "cn=a#b,dc=x",
    "cn=café,dc=x",
    "cn=😀,dc=x",
    "1.2.840.113556=#04024869",
    "cn=#4142,dc=x",
    "2.5.4.3=alice,dc=x",
    "02.005.004.003=alice,dc=x",
    "cn=a\\00b,dc=x",
    "cn=one,ou=two,ou=three,dc=four,dc=com",
]


class ParseValidDns(unittest.TestCase):
    pass


def make_valid_dn_case(dn, index):
    def test(self):
        parsed = parse_dn(dn)
        self.assertEqual(parsed.dn, dn)
        self.assertEqual(parse_dn(parsed.canonical).canonical, parsed.canonical)
        self.assertEqual(parsed.metrics.length, len(dn))
    return test


add_cases(ParseValidDns, "valid", VALID_DNS, make_valid_dn_case)


INVALID_DNS = [
    "cn",
    "=alice",
    "cn",
    "cn,dc=x",
    "cn==alice",
    "c n=alice",
    "cn@=alice",
    "1=alice",
    "3.1=alice",
    "1.40=alice",
    ".1.2=alice",
    "1.2.=alice",
    "cn= a",
    "cn=a ",
    "cn= a ",
    "cn=a\"b",
    "cn=a;b",
    "cn=a<b",
    "cn=a>b",
    "cn=a=b",
    "cn=a\x01b",
    "cn=a\x7fb",
    "cn=a\x00b".replace("\\x00", "\x00"),
    "cn=a\\",
    "cn=a\\x",
    "cn=a\\0",
    "cn=a\\0x",
    "cn=a\\zz",
    "cn=#",
    "cn=#0",
    "cn=#00x",
    "cn=#gg",
    "cn=a+",
    "cn=+,dc=x",
    "cn=a+,dc=x",
    "cn=a++uid=b",
    "cn=a+cn=b",
    "CN=a+cn=b",
    ",cn=a",
    "cn=a,",
    "cn=a,,dc=x",
    "cn=a,,,dc=x",
    "cn=a dc=x",
    "cn=a;dc=x",
]


class ParseInvalidDns(unittest.TestCase):
    pass


def make_invalid_dn_case(dn, index):
    def test(self):
        with self.assertRaises(LdapCageError) as caught:
            parse_dn(dn)
        self.assertEqual(caught.exception.code, DN_SYNTAX)
    return test


add_cases(ParseInvalidDns, "invalid", INVALID_DNS, make_invalid_dn_case)


CONTAINMENT_CASES = [
    ("uid=a,ou=users,dc=example,dc=com", "ou=users,dc=example,dc=com", True),
    ("ou=users,dc=example,dc=com", "ou=users,dc=example,dc=com", True),
    ("uid=a,ou=users,dc=example,dc=com", "dc=example,dc=com", True),
    ("uid=a,ou=users,dc=example,dc=com", "dc=com", True),
    ("uid=a,ou=users,dc=example,dc=com", "", True),
    ("uid=a,ou=admins,dc=example,dc=com", "ou=users,dc=example,dc=com", False),
    ("uid=a,ou=users2,dc=example,dc=com", "ou=users,dc=example,dc=com", False),
    ("uid=a,ou=xusers,dc=example,dc=com", "ou=users,dc=example,dc=com", False),
    ("uid=a,ou=users,dc=example,dc=com", "ou=users,dc=example", False),
    ("ou=users,dc=example,dc=com", "uid=a,ou=users,dc=example,dc=com", False),
    ("cn=a+uid=b,ou=x", "cn=a+uid=b,ou=x", True),
    ("cn=a+uid=b,ou=x", "uid=b+cn=a,ou=x", True),
    ("CN=a+UID=b,ou=x", "uid=b+cn=a,ou=x", True),
    ("cn=a+uid=b,ou=x", "cn=a,ou=x", False),
    ("cn=a\\2Cb,ou=x", "cn=a\\,b,ou=x", True),
    ("cn=a\\20b,ou=x", "cn=a b,ou=x", True),
    ("1.2.3=#4142,ou=x", "1.2.3=#4142,ou=x", True),
    ("1.2.3=#4142,ou=x", "1.2.3=AB,ou=x", False),
    ("cn=ab,ou=x", "1.2.3=#6162,ou=x", False),
    ("bad", "dc=x", False),
    ("cn=a,dc=x", "bad", False),
]


class DnContainmentMatrix(unittest.TestCase):
    pass


def make_containment_case(case, index):
    dn, base, expected = case
    def test(self):
        self.assertEqual(is_dn_within_base(dn, base), expected)
    return test


add_cases(DnContainmentMatrix, "containment", CONTAINMENT_CASES, make_containment_case)


BUILD_VALID_CASES = [
    ([{"uid": "alice"}], "", "uid=alice"),
    ([{"uid": "alice"}], "ou=users,dc=x", "uid=alice,ou=users,dc=x"),
    ([{"uid": "a,b"}], "ou=x", "uid=a\\,b,ou=x"),
    ([{"uid": "a=b"}], "ou=x", "uid=a\\=b,ou=x"),
    ([{"uid": " Alice "}], "ou=x", "uid=\\ Alice\\ ,ou=x"),
    ([{"cn": "a", "uid": "b"}], "ou=x", "cn=a+uid=b,ou=x"),
    ([[("uid", "alice")]], "ou=x", "uid=alice,ou=x"),
    ([("uid", "alice")], "ou=x", "uid=alice,ou=x"),
    ([{"uid": 123}], "ou=x", "uid=123,ou=x"),
    ([{"uid": True}], "ou=x", "uid=true,ou=x"),
    ([], "ou=x", "ou=x"),
    ([{"2.5.4.3": "alice"}], "ou=x", "cn=alice,ou=x"),
]


class BuildDnValidCases(unittest.TestCase):
    pass


def make_build_valid_case(case, index):
    rdns, base, expected = case
    def test(self):
        self.assertEqual(build_dn(rdns, base), expected)
        parse_dn(build_dn(rdns, base))
    return test


add_cases(BuildDnValidCases, "build_valid", BUILD_VALID_CASES, make_build_valid_case)


BUILD_INVALID_CASES = [
    ("uid=alice", "ou=x"),
    (None, "ou=x"),
    (123, "ou=x"),
    ([], "bad"),
    ([{}], "ou=x"),
    ([{"": "a"}], "ou=x"),
    ([{"bad attr": "a"}], "ou=x"),
    ([{"cn": ""}], "ou=x"),
    ([{"cn": None}], "ou=x"),
    ([{"cn": object()}], "ou=x"),
    ([{"cn": "a", "CN": "b"}], "ou=x"),
    ([{"1": "a"}], "ou=x"),
    ([{"3.1": "a"}], "ou=x"),
    ([{"cn": "a"}, "bad"], "ou=x"),
]


class BuildDnInvalidCases(unittest.TestCase):
    pass


def make_build_invalid_case(case, index):
    rdns, base = case
    def test(self):
        with self.assertRaises(LdapCageError):
            build_dn(rdns, base)
    return test


add_cases(BuildDnInvalidCases, "build_invalid", BUILD_INVALID_CASES, make_build_invalid_case)


class DnAuditAndImmutability(unittest.TestCase):
    def test_clean_dn_is_safe(self):
        self.assertTrue(audit_dn("uid=alice,ou=users,dc=x").safe)

    def test_invalid_dn_audit_is_critical_not_thrown(self):
        report = audit_dn("cn= a")
        self.assertFalse(report.safe)
        self.assertIn("PYLDAPCAGE_DN_SYNTAX", codes(report))

    def test_sensitive_attribute_is_blocked(self):
        report = audit_dn("userPassword=x,dc=x")
        self.assertFalse(report.safe)
        self.assertIn("PYLDAPCAGE_DN_ATTRIBUTE_DENIED", codes(report))

    def test_base_containment_policy(self):
        policy = {"base_dn": "ou=users,dc=x"}
        self.assertTrue(audit_dn("uid=a,ou=users,dc=x", policy).safe)
        self.assertFalse(audit_dn("uid=a,ou=admins,dc=x", policy).safe)

    def test_multivalued_warning_or_block(self):
        allowed = audit_dn("cn=a+uid=b,dc=x")
        self.assertTrue(allowed.safe)
        blocked = audit_dn("cn=a+uid=b,dc=x", "auth")
        self.assertFalse(blocked.safe)

    def test_nul_and_bidi_findings(self):
        nul = audit_dn("cn=a\\00b,dc=x")
        self.assertFalse(nul.safe)
        self.assertIn("PYLDAPCAGE_DN_NUL_BYTE", codes(nul))
        bidi = audit_dn("cn=a\\u202eb,dc=x".replace("\\u202e", "\u202e"))
        self.assertFalse(bidi.safe)

    def test_validate_dn_raises_for_blocking_finding(self):
        with self.assertRaises(LdapCageError):
            validate_dn("userPassword=x,dc=x")

    def test_records_block_object_setattr(self):
        for obj in (parse_dn("cn=a"), parse_dn("cn=a").rdns[0], audit_dn("cn=a")):
            with self.assertRaises(AttributeError):
                object.__setattr__(obj, "injected", True)

    def test_numeric_oid_aliases_are_dn_policy_equivalent(self):
        report = audit_dn("2.5.4.35=x,dc=x")
        self.assertFalse(report.safe)
        self.assertIn("PYLDAPCAGE_DN_ATTRIBUTE_DENIED", codes(report))
        self.assertTrue(is_dn_within_base("2.5.4.3=a,dc=x", "cn=a,dc=x"))
        self.assertTrue(is_dn_within_base("cn=a,dc=x", "02.005.004.003=a,dc=x"))

    def test_numeric_oid_alias_cannot_duplicate_multivalued_rdn_attribute(self):
        with self.assertRaises(LdapCageError):
            parse_dn("cn=a+2.5.4.3=b,dc=x")
        with self.assertRaises(LdapCageError):
            parse_dn("commonName=a+cn=b,dc=x")

    def test_memoryview_escape_copy(self):
        backing = bytearray(b"abc")
        escaped = escape_dn_bytes(memoryview(backing))
        backing[:] = b"***"
        self.assertEqual(escaped, "abc")

    def test_invalid_escape_input_type(self):
        with self.assertRaises(LdapCageError) as caught:
            escape_dn_bytes("abc")
        self.assertEqual(caught.exception.code, INPUT_TYPE)
