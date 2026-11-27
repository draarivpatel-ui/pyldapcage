from __future__ import annotations

import unittest

from pyldapcage import LdapCageError, audit_ldap_url, is_safe_ldap_url, parse_ldap_url, validate_ldap_url
from helpers import add_cases, codes


PARSE_CASES = [
    ("ldap://example.com", "ldap", "example.com", None, "", (), None, None),
    ("ldap://example.com:389", "ldap", "example.com", 389, "", (), None, None),
    ("ldaps://example.com:636/dc=x", "ldaps", "example.com", 636, "dc=x", (), None, None),
    ("ldaps://example.com/dc=x?cn,mail", "ldaps", "example.com", None, "dc=x", ("cn", "mail"), None, None),
    ("ldaps://example.com/dc=x?cn,mail?base", "ldaps", "example.com", None, "dc=x", ("cn", "mail"), "base", None),
    ("ldaps://example.com/dc=x?cn,mail?one", "ldaps", "example.com", None, "dc=x", ("cn", "mail"), "one", None),
    ("ldaps://example.com/dc=x?cn,mail?sub", "ldaps", "example.com", None, "dc=x", ("cn", "mail"), "sub", None),
    ("ldaps://example.com/dc=x??sub?(uid=a)", "ldaps", "example.com", None, "dc=x", (), "sub", "(uid=a)"),
    ("ldaps://example.com/%63%6e=x", "ldaps", "example.com", None, "cn=x", (), None, None),
    ("ldaps://example.com/dc=x??sub?(uid=%2a)", "ldaps", "example.com", None, "dc=x", (), "sub", "(uid=*)"),
    ("ldaps://example.com/dc=x????x-ext=abc", "ldaps", "example.com", None, "dc=x", (), None, None),
    ("ldaps://[2001:4860:4860::8888]:636/dc=x", "ldaps", "2001:4860:4860::8888", 636, "dc=x", (), None, None),
    ("ldap:///dc=x", "ldap", "", None, "dc=x", (), None, None),
    ("ldapi:///dc=x", "ldapi", "", None, "dc=x", (), None, None),
    ("ldaps://example.com/", "ldaps", "example.com", None, "", (), None, None),
    ("ldaps://example.com", "ldaps", "example.com", None, "", (), None, None),
]


class ParseLdapUrlCases(unittest.TestCase):
    pass


def make_parse_case(case, index):
    url, scheme, host, port, dn, attrs, scope, filter_text = case
    def test(self):
        parsed = parse_ldap_url(url)
        self.assertEqual(parsed.scheme, scheme)
        self.assertEqual(parsed.host, host)
        self.assertEqual(parsed.port, port)
        self.assertEqual(parsed.dn, dn)
        self.assertEqual(parsed.attributes, attrs)
        self.assertEqual(parsed.scope, scope)
        self.assertEqual(parsed.filter, filter_text)
    return test


add_cases(ParseLdapUrlCases, "parse", PARSE_CASES, make_parse_case)


INVALID_URLS = [
    "",
    "example.com",
    "http://example.com/dc=x",
    "ldap:/example.com",
    "ldap//example.com",
    "ldap://example.com#frag",
    "ldap://example.com?cn",
    "ldap://:389/dc=x",
    "ldap://example.com:abc/dc=x",
    "ldap://example.com:/dc=x",
    "ldap://example.com:65536/dc=x",
    "ldap://example.com:999999/dc=x",
    "ldap://[::1/dc=x",
    "ldap://::1/dc=x",
    "ldap://exa]mple.com/dc=x",
    "ldap://[::1]x/dc=x",
    "ldap://[::1]:abc/dc=x",
    "ldap://example.com/%zz",
    "ldap://example.com/%0",
    "ldap://example.com/cn= a",
    "ldap://example.com/cn=a,",
    "ldap://example.com/cn=a/b",
    "ldap://example.com/dc=x?cn,,mail",
    "ldap://example.com/dc=x?bad attr",
    "ldap://example.com/dc=x??tree",
    "ldap://example.com/dc=x??SUB",
    "ldap://example.com/dc=x??sub?(uid=*",
    "ldap://example.com/dc=x??sub?uid=*)",
    "ldap://example.com/dc=x??sub?(uid=a)?x=1,,y=2",
    "ldap://example.com/dc=x??sub?(uid=a)?1=x",
    "ldap://example.com/dc=x??sub?(uid=a)?x=1?extra",
    "ldap://example.com/dc=x?cn?sub?(uid=a)?x=1?extra",
    "ldap://user%zz@example.com/dc=x",
    "ldap://example.com/%ff",
]


class ParseInvalidUrls(unittest.TestCase):
    pass


def make_invalid_url_case(url, index):
    def test(self):
        with self.assertRaises(LdapCageError):
            parse_ldap_url(url)
    return test


add_cases(ParseInvalidUrls, "invalid", INVALID_URLS, make_invalid_url_case)


SSRF_CASES = [
    ("ldaps://8.8.8.8/dc=x", True, ()),
    ("ldaps://127.0.0.1/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST",)),
    ("ldaps://127.1/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST", "PYLDAPCAGE_URL_NUMERIC_HOST_ENCODING")),
    ("ldaps://2130706433/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST", "PYLDAPCAGE_URL_NUMERIC_HOST_ENCODING")),
    ("ldaps://0x7f000001/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST", "PYLDAPCAGE_URL_NUMERIC_HOST_ENCODING")),
    ("ldaps://0177.0.0.1/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST", "PYLDAPCAGE_URL_NUMERIC_HOST_ENCODING")),
    ("ldaps://08.0.0.1/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST",)),
    ("ldaps://10.0.0.1/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST",)),
    ("ldaps://172.16.0.1/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST",)),
    ("ldaps://172.31.255.255/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST",)),
    ("ldaps://192.168.1.1/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST",)),
    ("ldaps://169.254.1.1/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST",)),
    ("ldaps://169.254.169.254/dc=x", False, ("PYLDAPCAGE_URL_CLOUD_METADATA",)),
    ("ldaps://169.254.170.23/dc=x", False, ("PYLDAPCAGE_URL_CLOUD_METADATA",)),
    ("ldaps://100.100.2.148/dc=x", False, ("PYLDAPCAGE_URL_CLOUD_METADATA",)),
    ("ldaps://100.64.0.1/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST",)),
    ("ldaps://0.0.0.0/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST",)),
    ("ldaps://192.0.2.1/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST",)),
    ("ldaps://198.51.100.1/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST",)),
    ("ldaps://203.0.113.1/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST",)),
    ("ldaps://224.0.0.1/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST",)),
    ("ldaps://255.255.255.255/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST",)),
    ("ldaps://localhost/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST",)),
    ("ldaps://localhost./dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST",)),
    ("ldaps://x.localhost/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST",)),
    ("ldaps://[::1]/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST",)),
    ("ldaps://[::]/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST",)),
    ("ldaps://[fc00::1]/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST",)),
    ("ldaps://[fd00::1]/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST",)),
    ("ldaps://[fd00:ec2::23]/dc=x", False, ("PYLDAPCAGE_URL_CLOUD_METADATA",)),
    ("ldaps://[fe80::1]/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST",)),
    ("ldaps://[ff02::1]/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST",)),
    ("ldaps://[2001:db8::1]/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST",)),
    ("ldaps://[::ffff:127.0.0.1]/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST", "PYLDAPCAGE_URL_NUMERIC_HOST_ENCODING")),
    ("ldaps://[::ffff:8.8.8.8]/dc=x", False, ("PYLDAPCAGE_URL_NUMERIC_HOST_ENCODING",)),
    ("ldaps://[::127.0.0.1]/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST", "PYLDAPCAGE_URL_NUMERIC_HOST_ENCODING")),
    ("ldaps://[64:ff9b::7f00:1]/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST", "PYLDAPCAGE_URL_NUMERIC_HOST_ENCODING")),
    ("ldaps://[64:ff9b:1::7f00:1]/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST",)),
    ("ldaps://[2002:7f00:1::]/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST",)),
    ("ldaps://[2001::1]/dc=x", False, ("PYLDAPCAGE_URL_UNTRUSTED_HOST",)),
    ("ldaps://134744072/dc=x", False, ("PYLDAPCAGE_URL_NUMERIC_HOST_ENCODING",)),
    ("ldaps://0x08080808/dc=x", False, ("PYLDAPCAGE_URL_NUMERIC_HOST_ENCODING",)),
    ("ldaps://8.8/dc=x", False, ("PYLDAPCAGE_URL_NUMERIC_HOST_ENCODING",)),
]


class UrlSsrfMatrix(unittest.TestCase):
    pass


def make_ssrf_case(case, index):
    url, expected_safe, expected_codes = case
    def test(self):
        report = audit_ldap_url(url)
        self.assertEqual(report.safe, expected_safe)
        for code in expected_codes:
            self.assertIn(code, codes(report))
    return test


add_cases(UrlSsrfMatrix, "ssrf", SSRF_CASES, make_ssrf_case)


URL_AUDIT_CASES = [
    ("ldaps://directory.example.com/dc=x", True, ()),
    ("ldap://directory.example.com/dc=x", False, ("PYLDAPCAGE_URL_CLEARTEXT",)),
    ("ldapi:///dc=x", False, ("PYLDAPCAGE_URL_LDAPI_BLOCKED", "PYLDAPCAGE_URL_HOST_MISSING")),
    ("ldaps:///dc=x", False, ("PYLDAPCAGE_URL_HOST_MISSING",)),
    ("ldaps://user:pass@example.com/dc=x", False, ("PYLDAPCAGE_URL_CREDENTIALS",)),
    ("ldaps://example.com/dc=x????ext=1", False, ("PYLDAPCAGE_URL_EXTENSION_DENIED",)),
    ("ldaps://example.com/dc=x????!ext=1", False, ("PYLDAPCAGE_URL_EXTENSION_DENIED", "PYLDAPCAGE_URL_CRITICAL_EXTENSION")),
    ("ldaps://example.com/dc=x?userPassword??", False, ("PYLDAPCAGE_URL_ATTRIBUTE_DENIED",)),
    ("ldaps://example.com/dc=x???*(uid=*)", False, ()),
    ("ldaps://example.com/dc=x??sub?(objectClass=*)", False, ("PYLDAPCAGE_FILTER_TAUTOLOGY",)),
    ("ldaps://example.com/cn= a??sub?(uid=a)", False, ("PYLDAPCAGE_URL_SYNTAX",)),
    ("ldap://example.com/dc=x\x1b", False, ("PYLDAPCAGE_URL_CONTROL_CHARACTER",)),
    ("ldap://example.com/dc=x\u200e", False, ("PYLDAPCAGE_URL_CONTROL_CHARACTER",)),
]


class UrlPolicyAuditCases(unittest.TestCase):
    pass


def make_url_audit_case(case, index):
    url, expected_safe, expected_codes = case
    def test(self):
        report = audit_ldap_url(url)
        self.assertEqual(report.safe, expected_safe)
        for code in expected_codes:
            self.assertIn(code, codes(report))
    return test


add_cases(UrlPolicyAuditCases, "audit", URL_AUDIT_CASES, make_url_audit_case)


class UrlSpecificBehavior(unittest.TestCase):
    def test_validate_and_boolean_api(self):
        self.assertTrue(validate_ldap_url("ldaps://example.com/dc=x"))
        self.assertTrue(is_safe_ldap_url("ldaps://example.com/dc=x"))
        self.assertFalse(is_safe_ldap_url("ldap://127.0.0.1/dc=x"))
        with self.assertRaises(LdapCageError):
            validate_ldap_url("ldap://127.0.0.1/dc=x")

    def test_allow_cleartext_override(self):
        report = audit_ldap_url("ldap://example.com/dc=x", {"allow_cleartext_ldap": True})
        self.assertTrue(report.safe)

    def test_ldapi_socket_path_is_blocked_by_default(self):
        report = audit_ldap_url("ldapi://%2Fvar%2Frun%2Fslapd.sock/dc=x")
        self.assertFalse(report.safe)
        self.assertIn("PYLDAPCAGE_URL_LDAPI_BLOCKED", codes(report))

    def test_ldapi_socket_path_can_be_explicitly_allowed(self):
        report = audit_ldap_url("ldapi://%2Fvar%2Frun%2Fslapd.sock/dc=x", {"allow_ldapi": True})
        self.assertTrue(report.safe)
        self.assertEqual(parse_ldap_url("ldapi://%2Fvar%2Frun%2Fslapd.sock/dc=x").host, "/var/run/slapd.sock")

    def test_ldapi_relative_or_invalid_host_remains_blocked_when_ldapi_is_allowed(self):
        report = audit_ldap_url("ldapi://not-a-socket/dc=x", {"allow_ldapi": True})
        self.assertFalse(report.safe)
        self.assertIn("PYLDAPCAGE_URL_UNTRUSTED_HOST", codes(report))

    def test_private_override(self):
        report = audit_ldap_url("ldaps://10.0.0.1/dc=x", {"allow_private_hosts": True})
        self.assertTrue(report.safe)

    def test_percent_encoded_ldap_host_data_is_rejected_before_decoding(self):
        for url in (
            "ldaps://example%40example.com/dc=x",
            "ldaps://%65xample.com/dc=x",
            "ldaps://example%2ecom/dc=x",
            "ldap://example%2fcom/dc=x",
        ):
            with self.assertRaises(LdapCageError):
                parse_ldap_url(url)
            report = audit_ldap_url(url)
            self.assertFalse(report.safe)
            self.assertIn("PYLDAPCAGE_URL_SYNTAX", codes(report))

    def test_extension_encoded_comma_remains_in_value(self):
        parsed = parse_ldap_url("ldaps://example.com/dc=x????ext=a%2cb")
        self.assertEqual(parsed.extensions[0].value, "a,b")

    def test_critical_extension_is_unsafe_even_when_extensions_allowed(self):
        report = audit_ldap_url("ldaps://example.com/dc=x????!ext=1", {"allow_url_extensions": True})
        self.assertFalse(report.safe)
        self.assertIn("PYLDAPCAGE_URL_CRITICAL_EXTENSION", codes(report))

    def test_percent_decoded_extension_control_characters_are_blocked(self):
        for encoded in ("%1b", "%0a", "%e2%80%ae", "%e2%80%a8"):
            report = audit_ldap_url("ldaps://example.com/dc=x????ext=a" + encoded + "b", {"allow_url_extensions": True})
            self.assertFalse(report.safe)
            self.assertIn("PYLDAPCAGE_URL_CONTROL_CHARACTER", codes(report))

    def test_isatap_and_translated_ipv4_embedding_cannot_hide_loopback(self):
        for host in ("::5efe:7f00:1", "::200:5efe:7f00:1", "::ffff:0:7f00:1"):
            report = audit_ldap_url("ldaps://[" + host + "]/dc=x")
            self.assertFalse(report.safe)
            self.assertIn("PYLDAPCAGE_URL_UNTRUSTED_HOST", codes(report))
            self.assertIn("PYLDAPCAGE_URL_NUMERIC_HOST_ENCODING", codes(report))

    def test_additional_cloud_metadata_endpoints_are_blocked(self):
        for host in ("169.254.170.2", "100.100.100.200", "192.0.0.192"):
            report = audit_ldap_url("ldaps://" + host + "/dc=x")
            self.assertFalse(report.safe)
            self.assertIn("PYLDAPCAGE_URL_CLOUD_METADATA", codes(report))
        ipv6_report = audit_ldap_url("ldaps://[fd00:ec2::254]/dc=x")
        self.assertFalse(ipv6_report.safe)
        self.assertIn("PYLDAPCAGE_URL_CLOUD_METADATA", codes(ipv6_report))

    def test_special_use_ip_ranges_are_blocked_consistently(self):
        ipv4_report = audit_ldap_url("ldaps://192.88.99.1/dc=x")
        self.assertFalse(ipv4_report.safe)
        self.assertIn("PYLDAPCAGE_URL_UNTRUSTED_HOST", codes(ipv4_report))
        for host in ("3fff::1", "5f00::1", "100:0:0:1::1"):
            report = audit_ldap_url("ldaps://[" + host + "]/dc=x")
            self.assertFalse(report.safe)
            self.assertIn("PYLDAPCAGE_URL_UNTRUSTED_HOST", codes(report))

    def test_nested_max_findings_zero_remains_fail_closed(self):
        report = audit_ldap_url("ldaps://example.com/dc=x??sub?(uid=*)", {"max_findings": 0})
        self.assertFalse(report.safe)
        self.assertTrue(report.stats.findings_capped)
        self.assertGreater(report.stats.findings_total, 0)

    def test_nested_suppressed_findings_are_accounted_in_url_stats(self):
        report = audit_ldap_url("ldaps://example.com/userPassword=x??sub?(uid=*)", {"max_findings": 1})
        self.assertFalse(report.safe)
        self.assertTrue(report.stats.findings_capped)
        self.assertGreater(report.stats.findings_total, len(report.findings))

    def test_immutability(self):
        report = audit_ldap_url("ldaps://example.com/dc=x")
        with self.assertRaises(AttributeError):
            object.__setattr__(report, "safe", False)
        with self.assertRaises(AttributeError):
            object.__setattr__(report.url, "host", "evil.test")
