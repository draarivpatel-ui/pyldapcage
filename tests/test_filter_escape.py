from __future__ import annotations

import array
import unittest

from pyldapcage import INPUT_TOO_LARGE, INPUT_TYPE, FILTER_TEMPLATE, LdapCageError, build_filter, escape_filter_bytes, escape_filter_value, parse_filter
from helpers import add_cases


def expected_ascii_escape(byte):
    if byte in (0x00, 0x28, 0x29, 0x2A, 0x5C) or byte < 0x20 or byte >= 0x7F:
        return "\\" + format(byte, "02X")
    return chr(byte)


class EscapeAsciiMatrix(unittest.TestCase):
    pass


def make_ascii_case(byte, index):
    def test(self):
        self.assertEqual(escape_filter_bytes(bytes([byte])), expected_ascii_escape(byte))
        self.assertEqual(escape_filter_value(chr(byte)), expected_ascii_escape(byte))
    return test


add_cases(EscapeAsciiMatrix, "ascii_byte", list(range(128)), make_ascii_case)


ESCAPE_SEQUENCE_CASES = [
    (b"", ""),
    (b"abcXYZ019", "abcXYZ019"),
    (b"simple value", "simple value"),
    (b"!#$%&'+,-./:;<=>?@[]^_`{|}~", "!#$%&'+,-./:;<=>?@[]^_`{|}~"),
    (bytes([0, 1, 2, 15, 31]), "\\00\\01\\02\\0F\\1F"),
    (bytes([32, 33, 126]), " !~"),
    (bytes([127, 128, 255]), "\\7F\\80\\FF"),
    ("é".encode(), "\\C3\\A9"),
    ("€".encode(), "\\E2\\82\\AC"),
    ("😀".encode(), "\\F0\\9F\\98\\80"),
    ("\\e2\\98\\83".encode(), "\\5Ce2\\5C98\\5C83"),
    (b"*)()\\*", "\\2A\\29\\28\\29\\5C\\2A"),
    (b"a\x00b", "a\\00b"),
    (b"line\nbreak", "line\\0Abreak"),
    (b"carriage\rreturn", "carriage\\0Dreturn"),
    (b"tab\tvalue", "tab\\09value"),
    (bytes(range(32)), "".join("\\" + format(i, "02X") for i in range(32))),
    (bytes(range(32, 65)), " !\"#$%&'\\28\\29\\2A+,-./0123456789:;<=>?@"),
    (bytes(range(65, 97)), "ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\5C]^_`"),
    (bytes(range(97, 127)), "abcdefghijklmnopqrstuvwxyz{|}~"),
]


class EscapeByteSequences(unittest.TestCase):
    pass


def make_escape_sequence_case(case, index):
    data, expected = case
    def test(self):
        self.assertEqual(escape_filter_bytes(data), expected)
        self.assertEqual(escape_filter_bytes(bytearray(data)), expected)
        self.assertEqual(escape_filter_bytes(memoryview(data)), expected)
    return test


add_cases(EscapeByteSequences, "sequence", ESCAPE_SEQUENCE_CASES, make_escape_sequence_case)


INVALID_ESCAPE_INPUTS = [
    None,
    1,
    1.5,
    True,
    object(),
    [],
    {},
    set(),
    (1,),
    "text",
]


class EscapeInvalidInputs(unittest.TestCase):
    pass


def make_invalid_bytes_input(case, index):
    def test(self):
        with self.assertRaises(LdapCageError) as caught:
            escape_filter_bytes(case)
        self.assertEqual(caught.exception.code, INPUT_TYPE)
    return test


add_cases(EscapeInvalidInputs, "bytes_type", INVALID_ESCAPE_INPUTS, make_invalid_bytes_input)


INVALID_TEXT_INPUTS = [None, 1, 1.5, True, object(), [], {}, set(), (1,), b"text"]


def make_invalid_text_input(case, index):
    def test(self):
        with self.assertRaises(LdapCageError) as caught:
            escape_filter_value(case)
        self.assertEqual(caught.exception.code, INPUT_TYPE)
    return test


add_cases(EscapeInvalidInputs, "text_type", INVALID_TEXT_INPUTS, make_invalid_text_input)


class EscapeMemoryviewSafety(unittest.TestCase):
    def test_memoryview_is_copied_before_source_mutation(self):
        backing = bytearray(b"abc")
        escaped = escape_filter_bytes(memoryview(backing))
        backing[:] = b"***"
        self.assertEqual(escaped, "abc")

    def test_utf8_nonascii_is_escaped_bytewise(self):
        self.assertEqual(escape_filter_value("caf\u00e9"), "caf\\C3\\A9")

    def test_unpaired_surrogate_is_rejected(self):
        with self.assertRaises(LdapCageError):
            escape_filter_value("\ud800")

    def test_oversize_bytes_are_rejected_before_copy(self):
        data = memoryview(b"x" * (1024 * 1024 + 1))
        with self.assertRaises(LdapCageError):
            escape_filter_bytes(data)

    def test_non_byte_memoryview_format_is_rejected(self):
        data = memoryview(array.array("I", b"abcd"))
        with self.assertRaises(LdapCageError) as caught:
            escape_filter_bytes(data)
        self.assertEqual(caught.exception.code, INPUT_TYPE)

    def test_noncontiguous_memoryview_is_rejected(self):
        data = memoryview(bytearray(b"abcdef"))[::2]
        with self.assertRaises(LdapCageError) as caught:
            escape_filter_bytes(data)
        self.assertEqual(caught.exception.code, INPUT_TYPE)

    def test_multidimensional_memoryview_is_rejected(self):
        data = memoryview(bytearray(b"abcd")).cast("B", shape=[2, 2])
        with self.assertRaises(LdapCageError) as caught:
            escape_filter_bytes(data)
        self.assertEqual(caught.exception.code, INPUT_TYPE)

    def test_memoryview_limit_uses_nbytes_not_element_count(self):
        data = memoryview(array.array("I", b"x" * (1024 * 1024 + 4)))
        with self.assertRaises(LdapCageError) as caught:
            escape_filter_bytes(data)
        self.assertEqual(caught.exception.code, INPUT_TOO_LARGE)


VALID_BUILD_CASES = [
    ("(uid={user})", {"user": "alice"}, "(uid=alice)"),
    ("(uid={user})", {"user": "alice*"}, "(uid=alice\\2A)"),
    ("(uid={user})", {"user": "a(b)"}, "(uid=a\\28b\\29)"),
    ("(uid={user})", {"user": "a\\b"}, "(uid=a\\5Cb)"),
    ("(uid={user})", {"user": "a\x00b"}, "(uid=a\\00b)"),
    ("(uid={user})", {"user": "caf\u00e9"}, "(uid=caf\\C3\\A9)"),
    ("(&(uid={user})(objectClass=person))", {"user": "alice*)(objectClass=*"}, "(&(uid=alice\\2A\\29\\28objectClass=\\2A)(objectClass=person))"),
    ("(&(uid={user})(mail={mail}))", {"user": "a", "mail": "a@example.com"}, "(&(uid=a)(mail=a@example.com))"),
    ("(uid=pre{user}post)", {"user": "mid"}, "(uid=premidpost)"),
    ("(uid={user}{user})", {"user": "aa"}, "(uid=aaaa)"),
    ("(uid={user})", {"user": ""}, "(uid=)"),
    ("(uid={user})", {"user": 0}, "(uid=0)"),
    ("(uid={user})", {"user": 123}, "(uid=123)"),
    ("(uid={user})", {"user": -5}, "(uid=-5)"),
    ("(uid={user})", {"user": 1.5}, "(uid=1.5)"),
    ("(uid={user})", {"user": True}, "(uid=true)"),
    ("(uid={user})", {"user": False}, "(uid=false)"),
    ("(uid={user})", {"user": b"a*"}, "(uid=a\\2A)"),
    ("(uid={user})", {"user": bytearray(b"a(")}, "(uid=a\\28)"),
    ("(uid={user})", {"user": memoryview(b"a)")}, "(uid=a\\29)"),
    ("(cn={name})", {"name": "xldapcageparameter0x"}, "(cn=xldapcageparameter0x)"),
    ("(|(uid={user})(mail={user}))", {"user": "alice"}, "(|(uid=alice)(mail=alice))"),
    ("(!(uid={user}))", {"user": "alice"}, "(!(uid=alice))"),
    ("(memberOf={group})", {"group": "cn=a,ou=b,dc=c"}, "(memberOf=cn=a,ou=b,dc=c)"),
    ("(cn~= {name})", {"name": " Alice "}, "(cn~=  Alice )"),
]


class BuildFilterValidCases(unittest.TestCase):
    pass


def make_valid_build_case(case, index):
    template, params, expected = case
    def test(self):
        self.assertEqual(build_filter(template, params), expected)
        parse_filter(build_filter(template, params))
    return test


add_cases(BuildFilterValidCases, "valid", VALID_BUILD_CASES, make_valid_build_case)


INVALID_BUILD_CASES = [
    ("({attr}=alice)", {"attr": "uid"}),
    ("(u{attr}=alice)", {"attr": "id"}),
    ("(uid{op}alice)", {"op": "="}),
    ("(uid={user})(cn=x)", {"user": "alice"}),
    ("&{structure}", {"structure": "(uid=a)"}),
    ("(|{structure})", {"structure": "(uid=a)"}),
    ("(uid={user}", {"user": "alice"}),
    ("uid={user})", {"user": "alice"}),
    ("(uid={user})", {}),
    ("(uid={user})", {"other": "alice"}),
    ("(uid={user})", {"user": "a", "extra": "b"}),
    ("(uid=alice)", {"unused": "a"}),
    ("(uid={})", {"": "a"}),
    ("(uid={1bad})", {"1bad": "a"}),
    ("(uid={bad name})", {"bad name": "a"}),
    ("(uid={user)", {"user": "a"}),
    ("(uid=user})", {"user": "a"}),
    ("(uid={user}})", {"user": "a"}),
    ("(uid={{user}})", {"user": "a"}),
    ("(uid={user})", {"user": object()}),
    ("(uid={user})", {"user": None}),
    ("(uid={user})", {"user": float("nan")}),
    ("(uid={user})", {"user": float("inf")}),
    ("(uid={user})", {"user": []}),
    ("(uid={user})", {"user": {}}),
    ("(uid={user})", {"user": set()}),
    ("(uid={user})", {"user": (1,)}),
    ("(cn:a{rule}:=x)", {"rule": "b"}),
    ("(cn:dn:{rule}:=x)", {"rule": "1.2.3"}),
]


class BuildFilterInvalidCases(unittest.TestCase):
    pass


def make_invalid_build_case(case, index):
    template, params = case
    def test(self):
        with self.assertRaises(LdapCageError) as caught:
            build_filter(template, params)
        self.assertIn(caught.exception.code, (FILTER_TEMPLATE, INPUT_TYPE))
    return test


add_cases(BuildFilterInvalidCases, "invalid", INVALID_BUILD_CASES, make_invalid_build_case)


INJECTION_PAYLOADS = [
    "*",
    "*)(uid=*",
    "alice*)(objectClass=*",
    ")(|(uid=*))",
    "\\",
    "(objectClass=*)",
    "\x00",
    "\x00*)(uid=*",
    "admin\\2a",
    "a)(|(cn=*)(uid=*",
]


class BuildFilterInjectionPayloads(unittest.TestCase):
    pass


def make_injection_payload_case(payload, index):
    def test(self):
        output = build_filter("(&(uid={user})(objectClass=person))", {"user": payload})
        parsed = parse_filter(output)
        self.assertEqual(parsed.metrics.clauses, 2)
        uid_node = parsed.root.children[0]
        self.assertEqual(uid_node.type, "equality")
        self.assertEqual(uid_node.children, ())
        self.assertNotEqual(uid_node.type, "presence")
        self.assertTrue(uid_node.raw_value.startswith("\\00") or "\\28" in uid_node.raw_value.upper() or "\\5C" in uid_node.raw_value.upper() or uid_node.raw_value == "\\2A")
    return test


add_cases(BuildFilterInjectionPayloads, "payload", INJECTION_PAYLOADS, make_injection_payload_case)


class BuildFilterApiBehavior(unittest.TestCase):
    def test_static_filter_without_parameters_round_trips(self):
        self.assertEqual(build_filter("(uid=alice)", {}), "(uid=alice)")

    def test_static_invalid_filter_is_rejected(self):
        with self.assertRaises(LdapCageError):
            build_filter("uid=alice", {})

    def test_non_mapping_parameters_are_rejected(self):
        with self.assertRaises(LdapCageError) as caught:
            build_filter("(uid={user})", [])
        self.assertEqual(caught.exception.code, FILTER_TEMPLATE)

    def test_placeholder_can_be_a_substring_piece(self):
        output = build_filter("(mail=*@{domain})", {"domain": "example.com"})
        self.assertEqual(output, "(mail=*@example.com)")

    def test_byte_parameter_is_copied(self):
        backing = bytearray(b"abc")
        output = build_filter("(uid={user})", {"user": backing})
        backing[:] = b"***"
        self.assertEqual(output, "(uid=abc)")

    def test_sentinel_collision_is_avoided(self):
        template = "(uid=xldapcageparameter0x{user})"
        output = build_filter(template, {"user": "z"})
        self.assertEqual(output, "(uid=xldapcageparameter0xz)")
