# LDAP URL security notes

LDAP URLs combine network authority, a distinguished name, requested attributes, scope, filter, and extensions. `audit_ldap_url` validates the embedded DN and filter with the same firewalls used by the public DN and filter APIs.

The URL audit never resolves DNS. It classifies literal IP addresses offline. Loopback, private, link-local, non-global, IPv4-embedded IPv6, alternate numeric IPv4 encoding, cloud metadata, and pod identity targets are detected. DNS names therefore still need resolver and egress controls in the calling application.

Extensions are fail-closed by default. A critical extension remains unsafe even when non-critical extensions are allowed, because this library does not implement any extension semantics.
