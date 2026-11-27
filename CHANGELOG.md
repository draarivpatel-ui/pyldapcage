# Changelog

All notable changes to this project are documented here. The format is based on Keep a Changelog, and this project uses semantic versioning.

## [1.0.0] - 2026-01-01

### Added

- Strict iterative RFC 4515 filter parser with exact escaping and parameterized filter construction.
- LDAP injection firewall detection for tautologies, wildcard-only authentication, blind exfiltration, sensitive attributes, NUL bytes, malformed UTF-8, and complexity denial-of-service shapes.
- Strict RFC 4514 distinguished name parser with multi-valued RDNs, BER hexadecimal values, safe escaping, programmatic DN construction, and exact subtree containment.
- RFC 4516 LDAP URL validator with cleartext and local socket blocking, offline IP literal classification, alternate numeric IPv4 decoding, IPv4-embedded IPv6 detection, and cloud metadata defenses.
- Immutable tuple-backed policies, findings, parse trees, metrics, and audit results.
- Hardened `pyldapcage` CLI with JSON output, terminal neutralization, and safe exit codes.
- Comprehensive unittest suite, distribution validation, examples, and documentation.
