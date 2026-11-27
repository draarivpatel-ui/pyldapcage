# Security Policy

## Supported versions

Security fixes are applied to the latest release line.

| Version | Supported |
| --- | --- |
| 1.0.x | Yes |

## Reporting a vulnerability

Do not open a public issue for a vulnerability that can bypass parsing, escaping, subtree containment, URL validation, or policy enforcement.

Use the private GitHub Security Advisories flow for `draarivpatel-ui/pyldapcage` when the repository is public. Include a minimal input, the affected API, the expected result, the actual result, and whether the issue crosses a security boundary. Do not include secrets, private infrastructure addresses, or real incident data.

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

## Response expectations

Reports are triaged as soon as practical. A coordinated disclosure timeline is preferred when a fix requires API or downstream behavior changes.
