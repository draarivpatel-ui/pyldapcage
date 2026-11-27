from __future__ import annotations

import unittest

from pyldapcage import FILTER_SYNTAX, LdapCageError, parse_filter
from helpers import add_cases


# source, root type, depth, clauses, wildcards
VALID_STRUCTURE_CASES = [
    ("(uid=alice)", "equality", 1, 1, 0),
    ("(seeAlso=)", "equality", 1, 1, 0),
    ("(cn=Babs Jensen)", "equality", 1, 1, 0),
    ("(!(cn=Tim Howes))", "not", 2, 1, 0),
    ("(&(objectClass=Person)(|(sn=Jensen)(cn=Babs J*)))", "and", 3, 3, 1),
    ("(o=univ*of*mich*)", "substring", 1, 1, 3),
    ("(cn=a*)", "substring", 1, 1, 1),
    ("(cn=*a)", "substring", 1, 1, 1),
    ("(cn=*a*)", "substring", 1, 1, 2),
    ("(cn=a*b)", "substring", 1, 1, 1),
    ("(cn=a*b*c*d)", "substring", 1, 1, 3),
    ("(cn=*)", "presence", 1, 1, 1),
    ("(uid~=alice)", "approximate", 1, 1, 0),
    ("(uidNumber>=1000)", "greater_or_equal", 1, 1, 0),
    ("(uidNumber<=2000)", "less_or_equal", 1, 1, 0),
    ("(cn:=Betty Rubble)", "extensible", 1, 1, 0),
    ("(cn:caseExactMatch:=Fred Flintstone)", "extensible", 1, 1, 0),
    ("(sn:dn:2.4.6.8.10:=Barney Rubble)", "extensible", 1, 1, 0),
    ("(:caseExactMatch:=x)", "extensible", 1, 1, 0),
    ("(:dn:caseExactMatch:=x)", "extensible", 1, 1, 0),
    ("(cn:dn:=x)", "extensible", 1, 1, 0),
    ("(1.2.3:caseExactMatch:=x)", "extensible", 1, 1, 0),
    ("(1.2.3:dn:caseExactMatch:=x)", "extensible", 1, 1, 0),
    ("(cn;lang-en=alice)", "equality", 1, 1, 0),
    ("(2.5.4.3=alice)", "equality", 1, 1, 0),
    ("(02.005.4.3=alice)", "equality", 1, 1, 0),
    ("(cn=a\\2Ab)", "equality", 1, 1, 0),
    ("(cn=a\\28b\\29)", "equality", 1, 1, 0),
    ("(cn=a\\5Cb)", "equality", 1, 1, 0),
    ("(cn=a\\00b)", "equality", 1, 1, 0),
    ("(cn=\\C3\\A9)", "equality", 1, 1, 0),
    ("(cn=café)", "equality", 1, 1, 0),
    ("(cn=\\FF)", "equality", 1, 1, 0),
    ("(&(a=b))", "and", 2, 1, 0),
    ("(|(a=b))", "or", 2, 1, 0),
    ("(&(a=b)(c=d)(e=f))", "and", 2, 3, 0),
    ("(|(a=b)(c=d)(e=f))", "or", 2, 3, 0),
    ("(!(a=b))", "not", 2, 1, 0),
    ("(&(|(a=b)(c=d))(!(e=f)))", "and", 3, 3, 0),
    ("(|(&(a=b)(c=d))(!(e=f)))", "or", 3, 3, 0),
    ("(!(!(a=b)))", "not", 3, 1, 0),
]


class ParseValidStructures(unittest.TestCase):
    pass


def make_valid_structure_case(case, index):
    source, root_type, depth, clauses, wildcards = case
    def test(self):
        parsed = parse_filter(source)
        self.assertEqual(parsed.root.type, root_type)
        self.assertEqual(parsed.metrics.depth, depth)
        self.assertEqual(parsed.metrics.clauses, clauses)
        self.assertEqual(parsed.metrics.wildcards, wildcards)
        self.assertEqual(parsed.metrics.length, len(source))
    return test


add_cases(ParseValidStructures, "valid", VALID_STRUCTURE_CASES, make_valid_structure_case)


VALUE_CASES = [
    ("(uid=alice)", "alice", b"alice", True),
    ("(uid=)", "", b"", True),
    ("(uid=a\\20b)", "a b", b"a b", True),
    ("(uid=\\41\\42\\43)", "ABC", b"ABC", True),
    ("(uid=\\c3\\a9)", "é", "é".encode(), True),
    ("(uid=é)", "é", "é".encode(), True),
    ("(uid=\\ff)", None, b"\xff", False),
    ("(uid=\\ff\\fe)", None, b"\xff\xfe", False),
    ("(uid=a=b)", "a=b", b"a=b", True),
    ("(uid=a:b)", "a:b", b"a:b", True),
    ("(uid=a#b)", "a#b", b"a#b", True),
    ("(uid=a\x01b)", "a\x01b", b"a\x01b", True),
    ("(uid=😀)", "😀", "😀".encode(), True),
]


class ParseAssertionValues(unittest.TestCase):
    pass


def make_value_case(case, index):
    source, value, data, valid = case
    def test(self):
        node = parse_filter(source).root
        self.assertEqual(node.value, value)
        self.assertEqual(node.value_bytes, data)
        self.assertEqual(node.valid_utf8, valid)
    return test


add_cases(ParseAssertionValues, "value", VALUE_CASES, make_value_case)


SUBSTRING_CASES = [
    ("(cn=a*)", "a", (), None, 1),
    ("(cn=*a)", None, (), "a", 1),
    ("(cn=*a*)", None, ("a",), None, 2),
    ("(cn=a*b)", "a", (), "b", 1),
    ("(cn=a*b*c*)", "a", ("b", "c"), None, 3),
    ("(cn=*a*b*c)", None, ("a", "b"), "c", 3),
    ("(cn=\\2A*)", "*", (), None, 1),
    ("(cn=*\\2A*)", None, ("*",), None, 2),
]


class ParseSubstrings(unittest.TestCase):
    pass


def make_substring_case(case, index):
    source, initial, middle, final, wildcards = case
    def test(self):
        node = parse_filter(source).root
        self.assertEqual(node.type, "substring")
        self.assertEqual(node.initial, initial)
        self.assertEqual(node.middle, middle)
        self.assertEqual(node.final, final)
        self.assertEqual(node.wildcard_count, wildcards)
    return test


add_cases(ParseSubstrings, "substring", SUBSTRING_CASES, make_substring_case)


ATTRIBUTE_CASES = [
    ("(CN=alice)", "cn"),
    ("(cn;lang-en=alice)", "cn;lang-en"),
    ("(CN;LANG-EN=alice)", "cn;lang-en"),
    ("(2.5.4.3=alice)", "2.5.4.3"),
    ("(02.005.004.003=alice)", "2.5.4.3"),
    ("(memberOf=x)", "memberof"),
    ("(ms-MCS-AdmPwd=x)", "ms-mcs-admpwd"),
    ("(sshPublicKey=x)", "sshpublickey"),
]


class ParseAttributeCanonicalization(unittest.TestCase):
    pass


def make_attribute_case(case, index):
    source, expected = case
    def test(self):
        self.assertEqual(parse_filter(source).root.attribute_key, expected)
    return test


add_cases(ParseAttributeCanonicalization, "attribute", ATTRIBUTE_CASES, make_attribute_case)


INVALID_FILTERS = [
    "",
    "uid=alice",
    "x(uid=alice)",
    "(uid=alice",
    "uid=alice)",
    "()",
    "(uid)",
    "(=alice)",
    "(uid><=x)",
    "((uid=x))",
    "(uid=x)(cn=y)",
    "(uid=x) trailing",
    " trailing(uid=x)",
    "((uid=x)",
    "(uid=x))",
    "(&(uid=x)",
    "(&)",
    "(&x)",
    "(&(uid=x)",
    "(|(uid=x)",
    "(!)",
    "(!x)",
    "(!(uid=x)(cn=x))",
    "(!(uid=x)(cn=x))",
    "(&(uid=x)cn=y)",
    "(|(uid=x)cn=y)",
    "(cn=\\)",
    "(cn=\\0)",
    "(cn=\\0g)",
    "(cn=\\gg)",
    "(cn=\\x1)",
    "(cn=a\\)",
    "(cn=a\\z9)",
    "(cn=a\x00b)",
    "(cn=a(b)",
    "(cn=a)b)",
    "(cn=**)",
    "(cn=a**b)",
    "(cn=**a)",
    "(cn=a**)",
    "(cn=**a**)",
    "(cn~=a*b)",
    "(cn>=a*b)",
    "(cn<=a*b)",
    "(cn:caseExactMatch:=a*b)",
    "(c n=x)",
    "(cn!=x)",
    "(cn@=x)",
    "(cn;=x)",
    "(cn;;x=x)",
    "(cn;=x)",
    "(;cn=x)",
    "(1=x)",
    "(3.1=x)",
    "(1.40=x)",
    "(1.2.=x)",
    "(.1.2=x)",
    "(:=x)",
    "(:dn:=x)",
    "(cn::=x)",
    "(cn:dn:rule:extra:=x)",
    "(cn::rule:=x)",
    "(:dn:rule:extra:=x)",
    "(:dn::=x)",
    "(cn:bad rule:=x)",
    "(cn:1.40:=x)",
    "(cn:3.1:=x)",
    "(cn:caseExactMatch=x)",
    "(cn:caseExactMatch:x)",
]


class ParseInvalidFilters(unittest.TestCase):
    pass


def make_invalid_filter_case(source, index):
    def test(self):
        with self.assertRaises(LdapCageError) as caught:
            parse_filter(source)
        self.assertEqual(caught.exception.code, FILTER_SYNTAX)
        self.assertIsInstance(caught.exception.offset, int)
    return test


add_cases(ParseInvalidFilters, "invalid", INVALID_FILTERS, make_invalid_filter_case)


LOGICAL_TEMPLATES = []
for depth in (1, 2, 3, 4, 8, 16):
    LOGICAL_TEMPLATES.append(("(!" * depth + "(uid=a)" + ")" * depth, depth + 1))
for children in (1, 2, 3, 8, 32):
    LOGICAL_TEMPLATES.append(("&" if children == 0 else "(&" + "".join("(uid=a%d)" % i for i in range(children)) + ")", 2))
for depth in (2, 3, 5, 10):
    inner = "(uid=a)"
    for _ in range(depth - 1):
        inner = "(&" + inner + ")"
    LOGICAL_TEMPLATES.append((inner, depth + 1))


class ParseGeneratedLogicalShapes(unittest.TestCase):
    pass


def make_logical_case(case, index):
    source, minimum_depth = case
    def test(self):
        parsed = parse_filter(source)
        self.assertGreaterEqual(parsed.metrics.depth, minimum_depth - 1)
        self.assertEqual(parsed.metrics.clauses >= 1, True)
    return test


add_cases(ParseGeneratedLogicalShapes, "logical", LOGICAL_TEMPLATES, make_logical_case)


class ParseSpecificBehavior(unittest.TestCase):
    def test_deep_iterative_negation_parses_without_recursion_error(self):
        depth = 50000
        source = "(!" * depth + "(uid=a)" + ")" * depth
        parsed = parse_filter(source)
        self.assertEqual(parsed.metrics.depth, depth + 1)
        self.assertEqual(parsed.metrics.clauses, 1)

    def test_wide_iterative_and_parses_without_recursion_error(self):
        count = 10000
        source = "(&" + "".join("(uid=a%d)" % i for i in range(count)) + ")"
        parsed = parse_filter(source)
        self.assertEqual(parsed.metrics.clauses, count)
        self.assertEqual(parsed.metrics.depth, 2)

    def test_parse_input_type_is_typed(self):
        with self.assertRaises(LdapCageError):
            parse_filter(None)

    def test_oversize_input_is_typed(self):
        with self.assertRaises(LdapCageError):
            parse_filter("(uid=" + "a" * (1024 * 1024) + ")")

    def test_extensible_dn_and_rule_flags(self):
        node = parse_filter("(memberOf:dn:1.2.840.113556.1.4.1941:=x)").root
        self.assertTrue(node.dn_attributes)
        self.assertEqual(node.matching_rule_key, "1.2.840.113556.1.4.1941")

    def test_logical_node_positions_cover_outer_parentheses(self):
        node = parse_filter("(&(a=b)(c=d))").root
        self.assertEqual(node.start, 0)
        self.assertEqual(node.end, len("(&(a=b)(c=d))"))
