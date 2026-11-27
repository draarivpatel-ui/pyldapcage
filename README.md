# pyldapcage

`pyldapcage` is a zero-dependency Python security library for LDAP authentication, enterprise directory lookup, Active Directory, and OpenLDAP applications. It combines strict RFC 4514 distinguished name parsing, strict RFC 4515 search filter parsing, safe value escaping, parameterized filter construction, subtree containment checks, and RFC 4516 LDAP URL validation in one auditable package.

The library is designed for CWE-90 LDAP injection defense. It also detects wildcard-only authentication, common tautologies, blind LDAP exfiltration shapes, sensitive attribute probing, dangerous extensible matching rules, DN traversal, cleartext LDAP URLs, local socket URLs, loopback and private network targets, cloud metadata endpoints, and filter complexity denial-of-service patterns.

Python 3.9 through 3.13 are supported. There are no runtime dependencies.

## Install

```sh
python3 -m pip install pyldapcage
```

## Quick start

```python
from pyldapcage import audit_filter, build_dn, build_filter, is_dn_within_base

user_input = "alice*)(objectClass=*"
filter_text = build_filter(
    "(&(uid={user})(objectClass=person))",
    {"user": user_input},
)

# The input is data, not filter structure:
# (&(uid=alice\2A\29\28objectClass=\2A)(objectClass=person))

report = audit_filter(filter_text, "auth")
if not report.safe:
    raise ValueError("unsafe LDAP filter")

dn = build_dn([{"uid": user_input}], "ou=users,dc=example,dc=com")
if not is_dn_within_base(dn, "ou=users,dc=example,dc=com"):
    raise ValueError("DN escaped the users subtree")
```

## Security model

`parse_filter`, `parse_dn`, and `parse_ldap_url` validate syntax and return immutable parse trees. They raise typed `LdapCageError` exceptions for invalid input.

`audit_filter`, `audit_dn`, and `audit_ldap_url` return immutable reports instead of raising for policy violations. A report is unsafe when it contains a `high` or `critical` finding, or when the configured finding cap hides any finding. `medium`, `low`, and `info` findings are advisory.

`validate_filter`, `validate_dn`, and `validate_ldap_url` return `True` for acceptable input and raise `LdapCageError` with `PYLDAPCAGE_FILTER_UNSAFE`, `PYLDAPCAGE_DN_UNSAFE`, or `PYLDAPCAGE_URL_UNSAFE` for blocking findings.

The default policy is `strict`. Choose `search` or `directory` only when that behavior matches the trust boundary. Escaping is never a substitute for structural validation. Use `build_filter` for filter construction and `build_dn` for DN construction.

## RFC 4515 filter safety

### Escaping

```python
from pyldapcage import escape_filter_bytes, escape_filter_value

escape_filter_value("a*()\\")
# 'a\\2A\\28\\29\\5C'

escape_filter_bytes(bytes([0x61, 0x00, 0xC3, 0xA9]))
# 'a\\00\\C3\\A9'
```

`escape_filter_value` encodes text as UTF-8 first, then escapes every byte required by RFC 4515 or treated as ambiguous by the security model. This includes `*`, `(`, `)`, `\`, NUL, control bytes, DEL, and all non-ASCII bytes. Hexadecimal escapes are deterministic uppercase `\XX` sequences.

`escape_filter_bytes` accepts `bytes`, `bytearray`, and `memoryview`. Input length is checked before copying, so a large or mutable view cannot expand after validation or mutate the escaped result.

### Parameterized filters

```python
from pyldapcage import build_filter

filter_text = build_filter(
    "(&(uid={user})(memberOf={group}))",
    {
        "user": "alice",
        "group": "cn=admins,ou=groups,dc=example,dc=com",
    },
)
```

Placeholder names use `{name}`. Missing, unused, malformed, or incorrectly positioned parameters are rejected with `PYLDAPCAGE_FILTER_TEMPLATE`. The template is parsed with sentinel values before user data is inserted. Interpolation in an attribute name, operator, matching rule, or raw filter structure is rejected.

### Parsing and auditing

```python
from pyldapcage import audit_filter, parse_filter

parsed = parse_filter("(&(uid=alice)(mail=*@example.com))")
print(parsed.metrics.depth, parsed.metrics.clauses)

report = audit_filter("(|(uid=*)(objectClass=*))", "auth")
for finding in report.findings:
    print(finding.severity, finding.code, finding.message)
```

The iterative parser supports:

- `(&...)`, `(|...)`, and `(!...)`
- equality, approximate, greater-or-equal, and less-or-equal assertions
- presence filters such as `(cn=*)`
- substring filters such as `(cn=alice*smith)`
- extensible matches such as `(memberOf:dn:1.2.840.113556.1.4.1941:=cn=admins,dc=example,dc=com)`
- RFC 4515 `\XX` hexadecimal escapes
- empty assertion values such as `(seeAlso=)`

The parser uses an explicit stack rather than recursive descent. Audit budgets independently limit length, depth, clauses, wildcards, and findings.

Detected security shapes include:

- objectClass presence tautologies and OR-injection tautologies
- negated tautologies
- wildcard-only identity filters
- leading wildcards and substring probe patterns
- presence or substring access to password, secret, token, hash, and key attributes
- NUL bytes, malformed UTF-8, control characters, and bidi formatting characters
- denied attributes and attributes outside a configured allowlist
- disallowed extensible match syntax, `:dn:` matching, unapproved matching rules, and the Active Directory in-chain matching rule `1.2.840.113556.1.4.1941`

## RFC 4514 distinguished names

```python
from pyldapcage import build_dn, escape_dn_value, is_dn_within_base

escape_dn_value(" Alice, Jr. ")
# '\\ Alice\\, Jr.\\ '

dn = build_dn(
    [{"uid": "alice,ou=admins,dc=example,dc=com"}],
    "ou=users,dc=example,dc=com",
)
```

The DN parser handles:

- multi-valued RDNs such as `cn=alice+uid=a123,ou=users,dc=example,dc=com`
- hexadecimal escapes such as `\2C` and `\20`
- BER hexadecimal values such as `#04024869`
- descriptor and numeric OID attribute types
- case-insensitive attribute type normalization and numeric OID canonicalization
- strict rejection of unescaped leading spaces, trailing spaces, separators, quotes, angle brackets, semicolons, equals signs, NUL, and control characters

`escape_dn_value` uses conservative valid RFC 4514 escaping. It escapes control bytes and non-ASCII UTF-8 bytes deterministically. This avoids inconsistent Unicode treatment while preserving exact value bytes.

`is_dn_within_base(dn, base_dn)` parses both names and compares the base as an exact complete-RDN suffix. Multi-valued RDNs are compared as unordered attribute sets. BER hexadecimal values and string values are not conflated. Invalid input is never considered inside the base.

```python
is_dn_within_base(
    "uid=alice,ou=users,dc=example,dc=com",
    "ou=users,dc=example,dc=com",
)
# True

is_dn_within_base(
    "uid=alice,ou=admins,dc=example,dc=com",
    "ou=users,dc=example,dc=com",
)
# False
```

## RFC 4516 LDAP URL validation

```python
from pyldapcage import audit_ldap_url

report = audit_ldap_url(
    "ldaps://directory.example.com/ou=users,dc=example,dc=com?cn,mail?sub?(uid=alice)"
)
```

URL validation covers:

- `ldap://`, `ldaps://`, and `ldapi://` scheme validation
- cleartext `ldap://` blocking unless explicitly allowed
- `ldapi://` local socket blocking unless explicitly allowed
- credential-like user information in the authority
- missing or malformed hosts and ports
- loopback, private, link-local, non-global, multicast, documentation, and cloud metadata IP targets
- the AWS metadata endpoint, EKS Pod Identity endpoint `169.254.170.23`, and IPv6 endpoint `fd00:ec2::23`
- IPv4-mapped, IPv4-compatible, and NAT64 IPv4-embedded IPv6 addresses
- decimal, octal, hexadecimal, and shortened IPv4 encodings
- `localhost` and trailing-dot forms
- embedded DN and filter validation with the same RFC 4514 and RFC 4515 firewalls
- requested attributes, scope, extensions, control characters, and bidi formatting characters

The URL audit never resolves DNS. DNS names still require resolver control, pinning, or egress enforcement in the calling application.

## Policies and presets

```python
from pyldapcage import audit_filter, create_policy, get_policy

auth = get_policy("auth")
custom = create_policy({
    "name": "auth",
    "allowed_attributes": ["uid", "mail", "memberOf"],
    "max_depth": 3,
    "max_clauses": 4,
})

audit_filter("(uid=alice)", custom)
```

Presets:

- `strict`: secure default for validation boundaries
- `auth`: smallest budgets for login and bind lookup filters
- `search`: balanced user search policy with larger budgets
- `directory`: administrative directory policy that permits extensible matching and larger structures while still blocking denied matching rules and unsafe network targets

Policies are immutable tuple-backed objects. Attribute and matching-rule names are canonicalized case-insensitively, including numeric OID normalization. Unknown policy keys, invalid types, invalid names, zero-sized critical budgets, and malformed arrays throw `PYLDAPCAGE_POLICY_ERROR`. `max_findings=0` is valid and fail-closed: any finding suppresses detail and makes the audit unsafe.

Important policy fields include `max_length`, `max_depth`, `max_clauses`, `max_wildcards`, `max_findings`, `allowed_attributes`, `denied_attributes`, `sensitive_attributes`, `allowed_matching_rules`, `denied_matching_rules`, `base_dn`, and the URL host and scheme allowances.

## CLI

```sh
pyldapcage audit-filter '(uid=alice)' --policy auth --json
pyldapcage audit-dn 'uid=alice,ou=users,dc=example,dc=com' --json
pyldapcage audit-url 'ldaps://directory.example.com/dc=example,dc=com??sub?(uid=alice)' --json
pyldapcage escape-filter 'alice*)(objectClass=*'
pyldapcage escape-dn ' Alice, Jr. '
pyldapcage check-base 'uid=alice,ou=users,dc=example,dc=com' 'ou=users,dc=example,dc=com'
```

Use `-` as the input argument to read one value from standard input. Exit code `0` means safe or within base, `1` means unsafe or outside base, and `2` means usage or invocation failure. CLI output is terminal-neutralized by escaping ANSI controls, C0 and C1 controls, and bidi formatting characters.

## Errors

All library errors use `LdapCageError` with:

- `code`: stable machine-readable `PYLDAPCAGE_*` code
- `detail`: optional immutable structured detail
- `offset`: optional input offset for syntax and audit errors

Attacker-controlled input is deliberately kept out of exception strings.

## Immutability

Policies, findings, parse trees, metrics, and audit results are tuple-backed immutable objects. They have no instance dictionary, so both normal assignment and direct `object.__setattr__` mutation attempts fail. Collections are copied to tuples or read-only mappings. Bytes-like input is length-checked before being copied.

## Examples

Run the examples locally:

```sh
PYTHONPATH=src python3 examples/authentication_filter.py
PYTHONPATH=src python3 examples/directory_search.py
PYTHONPATH=src python3 examples/url_policy.py
```

## Development verification

```sh
PYTHONPATH=src python3 -m unittest discover -s tests
python3 -m build
python3 scripts/check_dist.py
```

The test suite covers RFC conformance, injection resistance, immutable output, CLI behavior, repository hygiene, and iterative denial-of-service defense.

## License

MIT
