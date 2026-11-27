from __future__ import annotations

import unittest

from pyldapcage import FILTER_UNSAFE, LdapCageError, audit_filter, create_policy, is_safe_filter, validate_filter
from helpers import add_cases, codes


ATTACK_CASES = [
    ("(objectClass=*)", False, "PYLDAPCAGE_FILTER_TAUTOLOGY"),
    ("(|(uid=*)(objectClass=*))", False, "PYLDAPCAGE_FILTER_TAUTOLOGY"),
    ("(|(uid=*)(cn=*))", False, "PYLDAPCAGE_FILTER_OR_BROADENS_SCOPE"),
    ("(!(objectClass=*))", False, "PYLDAPCAGE_FILTER_NEGATED_TAUTOLOGY"),
    ("(uid=*)", False, "PYLDAPCAGE_FILTER_WILDCARD_ONLY"),
    ("(sAMAccountName=*)", False, "PYLDAPCAGE_FILTER_WILDCARD_ONLY"),
    ("(userPrincipalName=*)", False, "PYLDAPCAGE_FILTER_WILDCARD_ONLY"),
    ("(mail=*)", False, "PYLDAPCAGE_FILTER_WILDCARD_ONLY"),
    ("(cn=*)", False, "PYLDAPCAGE_FILTER_WILDCARD_ONLY"),
    ("(employeeID=*)", False, "PYLDAPCAGE_FILTER_WILDCARD_ONLY"),
    ("(cn=*a)", False, "PYLDAPCAGE_FILTER_LEADING_WILDCARD"),
    ("(cn=*ab)", False, "PYLDAPCAGE_FILTER_LEADING_WILDCARD"),
    ("(cn=a*)", False, "PYLDAPCAGE_FILTER_BLIND_EXFILTRATION"),
    ("(cn=*a*)", False, "PYLDAPCAGE_FILTER_BLIND_EXFILTRATION"),
    ("(cn=a*b*)", False, "PYLDAPCAGE_FILTER_BLIND_EXFILTRATION"),
    ("(cn=*a*b*)", False, "PYLDAPCAGE_FILTER_BLIND_EXFILTRATION"),
    ("(cn=*ab*cde)", False, "PYLDAPCAGE_FILTER_LEADING_WILDCARD"),
    ("(cn=a\\00b)", False, "PYLDAPCAGE_FILTER_NUL_BYTE"),
    ("(cn=\\00)", False, "PYLDAPCAGE_FILTER_NUL_BYTE"),
    ("(cn=\\ff)", True, "PYLDAPCAGE_FILTER_CONTROL_CHARACTER"),
    ("(cn=a\x01b)", True, "PYLDAPCAGE_FILTER_CONTROL_CHARACTER"),
    ("(cn=a\u202eb)", True, "PYLDAPCAGE_FILTER_CONTROL_CHARACTER"),
    ("(memberOf:dn:1.2.840.113556.1.4.1941:=x)", False, "PYLDAPCAGE_FILTER_DANGEROUS_MATCHING_RULE"),
    ("(memberOf:dn:01.02.840.113556.1.4.1941:=x)", False, "PYLDAPCAGE_FILTER_DANGEROUS_MATCHING_RULE"),
    ("(cn:caseExactMatch:=x)", False, "PYLDAPCAGE_FILTER_EXTENSIBLE_MATCH_DENIED"),
    ("(cn:dn:=x)", False, "PYLDAPCAGE_FILTER_DN_MATCHING_DENIED"),
    ("(:caseExactMatch:=x)", False, "PYLDAPCAGE_FILTER_EXTENSIBLE_MATCH_DENIED"),
    ("(uid=alice)", True, None),
    ("(&(uid=alice)(objectClass=person))", True, None),
    ("(cn=abcdef*)", True, None),
    ("(mail=*@example.com)", False, "PYLDAPCAGE_FILTER_LEADING_WILDCARD"),
]


class FilterAttackMatrix(unittest.TestCase):
    pass


def make_attack_case(case, index):
    source, expected_safe, expected_code = case
    def test(self):
        report = audit_filter(source)
        self.assertEqual(report.safe, expected_safe)
        if expected_code is not None:
            self.assertIn(expected_code, codes(report))
    return test


add_cases(FilterAttackMatrix, "attack", ATTACK_CASES, make_attack_case)


SENSITIVE_ATTRIBUTES = [
    "userPassword",
    "unicodePwd",
    "ntHash",
    "krbPrincipalKey",
    "secret",
    "token",
    "sshPublicKey",
    "password",
    "supplementalCredentials",
    "ms-MCS-AdmPwd",
    "authPassword",
    "apiKey",
    "privateKey",
]


class SensitiveAttributeMatrix(unittest.TestCase):
    pass


def make_sensitive_case(attribute, index):
    def test(self):
        equality = audit_filter("(" + attribute + "=x)")
        presence = audit_filter("(" + attribute + "=*)")
        substring = audit_filter("(" + attribute + "=a*)")
        self.assertFalse(equality.safe)
        self.assertFalse(presence.safe)
        self.assertFalse(substring.safe)
        self.assertIn("PYLDAPCAGE_FILTER_ATTRIBUTE_DENIED", codes(equality))
        self.assertIn("PYLDAPCAGE_FILTER_SENSITIVE_ATTRIBUTE", codes(presence))
        self.assertIn("PYLDAPCAGE_FILTER_BLIND_EXFILTRATION", codes(substring))
    return test


add_cases(SensitiveAttributeMatrix, "sensitive", SENSITIVE_ATTRIBUTES, make_sensitive_case)


BUDGET_CASES = [
    ({"max_length": 10}, "(uid=alice)", "PYLDAPCAGE_FILTER_TOO_LONG"),
    ({"max_depth": 1}, "(&(a=b))", "PYLDAPCAGE_FILTER_TOO_DEEP"),
    ({"max_depth": 2}, "(&(&(a=b)))", "PYLDAPCAGE_FILTER_TOO_DEEP"),
    ({"max_clauses": 1}, "(&(a=b)(c=d))", "PYLDAPCAGE_FILTER_TOO_MANY_CLAUSES"),
    ({"max_wildcards": 0}, "(cn=*)", "PYLDAPCAGE_FILTER_TOO_MANY_WILDCARDS"),
    ({"max_wildcards": 1}, "(cn=*a*)", "PYLDAPCAGE_FILTER_TOO_MANY_WILDCARDS"),
]


class FilterBudgetMatrix(unittest.TestCase):
    pass


def make_budget_case(case, index):
    policy, source, expected_code = case
    def test(self):
        report = audit_filter(source, policy)
        self.assertFalse(report.safe)
        self.assertIn(expected_code, codes(report))
    return test


add_cases(FilterBudgetMatrix, "budget", BUDGET_CASES, make_budget_case)


class FilterAuditPolicyBehavior(unittest.TestCase):
    def test_max_findings_zero_is_fail_closed(self):
        report = audit_filter("(uid=*)", {"max_findings": 0})
        self.assertFalse(report.safe)
        self.assertEqual(report.findings, ())
        self.assertTrue(report.stats.findings_capped)
        self.assertEqual(report.stats.findings_total, 1)

    def test_max_findings_zero_clean_filter_has_no_findings(self):
        report = audit_filter("(uid=alice)", {"max_findings": 0})
        self.assertTrue(report.safe)
        self.assertEqual(report.stats.findings_total, 0)

    def test_finding_cap_is_strict_and_fail_closed(self):
        report = audit_filter("(userPassword=*)", {"max_findings": 1})
        self.assertFalse(report.safe)
        self.assertEqual(len(report.findings), 1)
        self.assertTrue(report.stats.findings_capped)
        self.assertGreater(report.stats.findings_total, 1)

    def test_allowed_attributes_accept_case_and_oid_canonicalization(self):
        policy = create_policy({"allowed_attributes": ["UID", "02.005.004.003"]})
        self.assertTrue(audit_filter("(uid=alice)", policy).safe)
        report = audit_filter("(2.5.4.3=alice)", policy)
        self.assertNotIn("PYLDAPCAGE_FILTER_ATTRIBUTE_NOT_ALLOWED", codes(report))

    def test_allowed_attributes_reject_unlisted(self):
        report = audit_filter("(mail=a@x)", {"allowed_attributes": ["uid"]})
        self.assertFalse(report.safe)
        self.assertIn("PYLDAPCAGE_FILTER_ATTRIBUTE_NOT_ALLOWED", codes(report))

    def test_denied_attribute_option_canonicalization(self):
        report = audit_filter("(mail;lang-en=a@x)", {"denied_attributes": ["MAIL"]})
        self.assertFalse(report.safe)
        self.assertIn("PYLDAPCAGE_FILTER_ATTRIBUTE_DENIED", codes(report))

    def test_allowed_matching_rule_permits_safe_custom_rule_with_extensible_enabled(self):
        policy = {"allow_extensible_match": True, "allowed_matching_rules": ["caseExactMatch"]}
        report = audit_filter("(cn:caseExactMatch:=x)", policy)
        self.assertNotIn("PYLDAPCAGE_FILTER_MATCHING_RULE_NOT_ALLOWED", codes(report))
        self.assertNotIn("PYLDAPCAGE_FILTER_EXTENSIBLE_MATCH_DENIED", codes(report))

    def test_unlisted_matching_rule_is_blocked(self):
        policy = {"allow_extensible_match": True, "allowed_matching_rules": ["caseExactMatch"]}
        report = audit_filter("(cn:caseIgnoreMatch:=x)", policy)
        self.assertFalse(report.safe)
        self.assertIn("PYLDAPCAGE_FILTER_MATCHING_RULE_NOT_ALLOWED", codes(report))

    def test_dn_match_override(self):
        policy = {"allow_extensible_match": True, "allow_dn_attributes": True}
        report = audit_filter("(cn:dn:=x)", policy)
        self.assertNotIn("PYLDAPCAGE_FILTER_DN_MATCHING_DENIED", codes(report))

    def test_numeric_oid_aliases_cannot_bypass_sensitive_policy(self):
        for attribute in ("2.5.4.35", "02.005.004.035"):
            report = audit_filter("(" + attribute + "=x)")
            self.assertFalse(report.safe)
            self.assertIn("PYLDAPCAGE_FILTER_ATTRIBUTE_DENIED", codes(report))
            self.assertIn("PYLDAPCAGE_FILTER_SENSITIVE_ATTRIBUTE", codes(report))

    def test_numeric_oid_identity_and_objectclass_aliases_are_blocked(self):
        objectclass_report = audit_filter("(2.5.4.0=*)")
        uid_report = audit_filter("(0.9.2342.19200300.100.1.1=*)")
        self.assertFalse(objectclass_report.safe)
        self.assertIn("PYLDAPCAGE_FILTER_TAUTOLOGY", codes(objectclass_report))
        self.assertFalse(uid_report.safe)
        self.assertIn("PYLDAPCAGE_FILTER_WILDCARD_ONLY", codes(uid_report))

    def test_numeric_oid_allowlist_equivalence_works_in_both_directions(self):
        self.assertNotIn("PYLDAPCAGE_FILTER_ATTRIBUTE_NOT_ALLOWED", codes(audit_filter("(2.5.4.3=x)", {"allowed_attributes": ["cn"]})))
        self.assertNotIn("PYLDAPCAGE_FILTER_ATTRIBUTE_NOT_ALLOWED", codes(audit_filter("(cn=x)", {"allowed_attributes": ["2.5.4.3"]})))

    def test_hex_escaped_short_substring_is_blind_exfiltration(self):
        report = audit_filter("(userPassword=\\61*)")
        self.assertFalse(report.safe)
        self.assertIn("PYLDAPCAGE_FILTER_BLIND_EXFILTRATION", codes(report))

    def test_positive_negative_complement_or_is_blocked(self):
        for source in (
            "(|(uid=a)(!(uid=a)))",
            "(|(uid=a)(!(uid=\\61)))",
            "(|(&(uid=a)(cn=b))(!(&(uid=a)(cn=b))))",
        ):
            report = audit_filter(source)
            self.assertFalse(report.safe)
            self.assertIn("PYLDAPCAGE_FILTER_TAUTOLOGY", codes(report))

    def test_deep_complement_detection_is_iterative(self):
        inner = "(uid=a)"
        for _ in range(1000):
            inner = "(&" + inner + ")"
        report = audit_filter("(|" + inner + "(!" + inner + "))", {"max_depth": 2000, "max_length": 20000})
        self.assertFalse(report.safe)
        self.assertIn("PYLDAPCAGE_FILTER_TAUTOLOGY", codes(report))

    def test_or_with_negated_branch_is_reported(self):
        report = audit_filter("(|(uid=a)(!(cn=b)))")
        self.assertIn("PYLDAPCAGE_FILTER_OR_BROADENS_SCOPE", codes(report))

    def test_attribute_less_extensible_match_cannot_bypass_attribute_policy(self):
        policy = {"allow_extensible_match": True, "allow_dn_attributes": True}
        report = audit_filter("(:dn:2.5.13.5:=admin)", policy)
        self.assertFalse(report.safe)
        self.assertIn("PYLDAPCAGE_FILTER_ATTRIBUTE_DENIED", codes(report))
        self.assertIn("PYLDAPCAGE_FILTER_SENSITIVE_ATTRIBUTE", codes(report))
        allowlist_policy = dict(policy)
        allowlist_policy["allowed_attributes"] = ["uid"]
        allowlist_report = audit_filter("(:dn:2.5.13.5:=admin)", allowlist_policy)
        self.assertFalse(allowlist_report.safe)
        self.assertIn("PYLDAPCAGE_FILTER_ATTRIBUTE_NOT_ALLOWED", codes(allowlist_report))

    def test_validate_filter_returns_true_and_raises(self):
        self.assertTrue(validate_filter("(uid=alice)"))
        with self.assertRaises(LdapCageError) as caught:
            validate_filter("(uid=*)")
        self.assertEqual(caught.exception.code, FILTER_UNSAFE)

    def test_boolean_api(self):
        self.assertTrue(is_safe_filter("(uid=alice)"))
        self.assertFalse(is_safe_filter("(uid=*)"))
        self.assertFalse(is_safe_filter(None))

    def test_syntax_audit_report_does_not_throw(self):
        report = audit_filter("uid=alice")
        self.assertFalse(report.safe)
        self.assertIn("PYLDAPCAGE_FILTER_SYNTAX", codes(report))

    def test_nonstring_audit_report_does_not_throw(self):
        report = audit_filter(None)
        self.assertFalse(report.safe)
        self.assertIn("PYLDAPCAGE_FILTER_SYNTAX", codes(report))

    def test_result_and_findings_are_immutable(self):
        report = audit_filter("(uid=*)")
        with self.assertRaises(AttributeError):
            object.__setattr__(report, "safe", True)
        with self.assertRaises(AttributeError):
            object.__setattr__(report.findings[0], "severity", "info")
        with self.assertRaises(AttributeError):
            object.__setattr__(report.metrics, "clauses", 0)

    def test_directory_preset_permits_extensible_shape(self):
        report = audit_filter("(cn:caseExactMatch:=x)", "directory")
        self.assertNotIn("PYLDAPCAGE_FILTER_EXTENSIBLE_MATCH_DENIED", codes(report))
