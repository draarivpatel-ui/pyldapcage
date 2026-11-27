"""Audit LDAP URLs under the strict network policy."""

from pyldapcage import audit_ldap_url

urls = [
    "ldaps://directory.example.com/ou=users,dc=example,dc=com?cn,mail?sub?(uid=alice)",
    "ldap://169.254.169.254/dc=example,dc=com??sub?(uid=alice)",
    "ldapi:///dc=example,dc=com",
]

for url in urls:
    report = audit_ldap_url(url)
    print(url)
    print("  safe:", report.safe)
    for finding in report.findings:
        print(" ", finding.severity, finding.code)
