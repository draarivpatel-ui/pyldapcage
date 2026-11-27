# Filter security notes

RFC 4515 assertion values are byte strings. `escape_filter_value` first encodes text as UTF-8, then escapes the structural characters required by the RFC together with NUL, control bytes, DEL, and every non-ASCII byte. This conservative output is valid RFC 4515 and avoids inconsistent treatment across directory products.

`build_filter` does not interpolate raw text. It parses the static template with sentinel values, proves that every placeholder occurs inside an assertion-value span, and only then inserts escaped parameter values. Placeholders in attribute names, operators, matching rules, or filter structure are rejected.

The audit is not a filter allowlist by itself. It is a deterministic security review that detects tautologies, wildcard-only identity lookups, blind extraction shapes, sensitive attributes, NUL bytes, malformed UTF-8, excessive complexity, extensible matching, and dangerous matching rules.
