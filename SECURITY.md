# Security policy

## Supported versions

Security fixes are applied to the latest public `main` branch and the latest published minor release. Older release lines are not maintained unless a release note explicitly says otherwise.

| Version | Supported |
| --- | --- |
| 1.x current minor | yes |
| Older minors | no |

## Reporting a vulnerability

Report suspected vulnerabilities privately through the private security advisory for this repository:

https://github.com/draarivpatel-ui/pyldapcage/security/advisories/new

Do not open a public issue for an unpatched vulnerability. Include the affected version, the Python version and operating system, a minimal input or reproduction, the expected behavior, the observed behavior, and a short assessment of security impact and preconditions.

Do not include real credentials, tokens, cookies, private keys, session data, production data, personal data, private infrastructure addresses, or real incident data in a report. Use synthetic examples and redact secrets, account names, hostnames, and exact secret values.

## Acknowledgment and coordinated disclosure timeline

- We aim to acknowledge a vulnerability report within 3 business days.
- We aim to complete initial triage and severity assessment within 14 days.
- We aim to release a fix or documented mitigation within 90 days of confirming a vulnerability, sooner for high severity issues when practical.
- We coordinate public disclosure with the reporter. A public advisory is normally published after a fixed release is available or on a mutually agreed date.
- Credit is given in release notes and the advisory unless the reporter prefers otherwise.
- If a report is not accepted as a vulnerability, we will explain the reasoning before closing the advisory.

## Vulnerability handling process

1. Receive the private report through the GitHub security advisory.
2. Reproduce the issue, determine affected versions, and assess severity.
3. Develop a fix with regression tests.
4. Publish the fixed state and prepare the advisory.
5. Publish coordinated disclosure notes with affected and fixed versions.

## Scope

In scope:

- parser differentials for RFC 4514, RFC 4515, or RFC 4516 input
- filter construction or escaping bypasses
- DN traversal or multi-valued RDN containment bypasses
- dangerous matching-rule or attribute canonicalization bypasses
- IP literal, IPv4-embedded IPv6, alternate numeric IPv4, or cloud metadata classification mistakes
- policy mutation or finding-cap bypasses
- crashes or untyped exceptions caused by hostile input

Out of scope:

- DNS rebinding or resolver behavior, because this package never resolves names
- LDAP server schema, matching-rule, or authorization behavior outside the documented conservative model
- cloud metadata endpoints that are not fixed well-known addresses
- denial of service from inputs within documented parser length limits
- vulnerabilities in applications that disable the secure defaults
