# Distinguished name security notes

A distinguished name is a sequence of complete RDNs. User input must be escaped as one value, not concatenated as raw DN syntax. `build_dn` performs that separation and validates every attribute type.

`is_dn_within_base` compares complete RDNs as a suffix. It does not perform string prefix matching. Multi-valued RDN components are compared as unordered sets, with attribute types normalized case-insensitively and numeric OIDs canonicalized.

The comparison uses exact canonical value bytes and preserves the distinction between BER hexadecimal values and string values. LDAP schema-specific matching can be broader, but exact comparison is conservative for an authorization boundary.
