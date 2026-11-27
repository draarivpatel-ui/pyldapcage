"""Build a DN safely and verify subtree containment."""

from pyldapcage import audit_dn, build_dn, is_dn_within_base

base = "ou=users,dc=example,dc=com"
user_input = "alice,ou=admins,dc=example,dc=com"
dn = build_dn([{"uid": user_input}], base)
inside = is_dn_within_base(dn, base)
report = audit_dn(dn, "strict")

print("dn:", dn)
print("inside base:", inside)
print("safe:", report.safe)
