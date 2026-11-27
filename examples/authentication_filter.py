"""Build and audit an authentication lookup filter."""

from pyldapcage import audit_filter, build_filter

user_input = "alice*)(objectClass=*"
filter_text = build_filter(
    "(&(uid={user})(objectClass=person))",
    {"user": user_input},
)
report = audit_filter(filter_text, "auth")

print("filter:", filter_text)
print("safe:", report.safe)
print("findings:", len(report.findings))
