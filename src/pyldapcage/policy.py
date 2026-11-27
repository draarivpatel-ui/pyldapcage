"""Immutable LDAP firewall policy objects and presets."""

from __future__ import annotations

from types import MappingProxyType
from typing import Any, Dict, Mapping, Optional

from ._util import canonicalize_attribute_name, canonicalize_matching_rule, has_control_or_bidi
from .errors import POLICY_ERROR, LdapCageError

LDAPCAGE_SENSITIVE_ATTRIBUTES = (
    "userpassword",
    "unicodepwd",
    "nthash",
    "krbprincipalkey",
    "secret",
    "token",
    "sshpublickey",
    "password",
    "supplementalcredentials",
    "ms-mcs-admpwd",
    "authpassword",
    "apikey",
    "privatekey",
)

LDAPCAGE_DANGEROUS_MATCHING_RULES = (
    "1.2.840.113556.1.4.1941",
)

_INTEGER_FIELDS = (
    "max_length",
    "max_depth",
    "max_clauses",
    "max_wildcards",
    "max_findings",
    "max_dn_length",
    "max_dn_rdns",
    "max_dn_multivalued",
    "max_dn_value_length",
    "max_url_length",
    "max_url_attributes",
)

_BOOLEAN_FIELDS = (
    "allow_leading_wildcard",
    "allow_extensible_match",
    "allow_dn_attributes",
    "block_tautologies",
    "block_wildcard_only",
    "block_sensitive_attributes",
    "allow_multivalued_rdn",
    "allow_cleartext_ldap",
    "allow_ldapi",
    "allow_missing_url_host",
    "allow_url_extensions",
    "allow_private_hosts",
    "allow_loopback_hosts",
    "allow_link_local_hosts",
    "allow_cloud_metadata",
    "allow_credentials_in_url",
)

_ARRAY_FIELDS = (
    "allowed_matching_rules",
    "denied_matching_rules",
    "allowed_attributes",
    "denied_attributes",
    "sensitive_attributes",
)

_FIELDS = (
    ("name",)
    + _INTEGER_FIELDS
    + _BOOLEAN_FIELDS
    + _ARRAY_FIELDS
    + ("base_dn",)
)

_POSITIVE_INTEGER_FIELDS = frozenset((
    "max_length",
    "max_depth",
    "max_clauses",
    "max_dn_length",
    "max_dn_rdns",
    "max_dn_value_length",
    "max_url_length",
))

_NULLABLE_ARRAY_FIELDS = frozenset(("allowed_matching_rules", "allowed_attributes"))


def policy_error(message: str, detail: Optional[Mapping[str, Any]] = None) -> LdapCageError:
    return LdapCageError(POLICY_ERROR, message, detail)


def _canonical_array(value: Any, key: str) -> tuple:
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple, set, frozenset)):
        raise policy_error("policy option must be an array of names", {"option": key})
    output = []
    seen = set()
    canonicalizer = canonicalize_matching_rule if key.endswith("matching_rules") else canonicalize_attribute_name
    for item in value:
        canonical = canonicalizer(item)
        if canonical is None:
            raise policy_error("policy array entry is not a valid LDAP name or OID", {"option": key})
        if canonical not in seen:
            seen.add(canonical)
            output.append(canonical)
    return tuple(output)


class LdapPolicy(tuple):
    """Tuple-backed immutable LDAP firewall policy.

    The tuple backing store has no instance dictionary, so normal assignment
    and direct object.__setattr__ mutation attempts both fail.
    """

    __slots__ = ()
    fields = _FIELDS

    def __new__(cls, **options: Any) -> "LdapPolicy":
        unknown = sorted(set(options) - set(_FIELDS))
        if unknown:
            raise policy_error("unknown LDAP policy option", {"option": unknown[0]})
        merged = dict(_BASE_FIELDS)
        merged["name"] = "strict"
        merged.update(options)
        options = merged
        values = []
        for field in _FIELDS:
            value = options[field]
            if field == "name":
                if not isinstance(value, str) or not value or len(value) > 64 or has_control_or_bidi(value):
                    raise policy_error("policy name must be a safe non-empty string of at most 64 characters")
                values.append(value)
            elif field in _INTEGER_FIELDS:
                if type(value) is not int or value < 0:
                    raise policy_error("policy option must be a non-negative integer", {"option": field})
                if field in _POSITIVE_INTEGER_FIELDS and value == 0:
                    raise policy_error("policy option must be greater than zero", {"option": field})
                values.append(value)
            elif field in _BOOLEAN_FIELDS:
                if type(value) is not bool:
                    raise policy_error("policy option must be a boolean", {"option": field})
                values.append(value)
            elif field in _ARRAY_FIELDS:
                if value is None:
                    if field not in _NULLABLE_ARRAY_FIELDS:
                        raise policy_error("policy option cannot be null", {"option": field})
                    values.append(None)
                else:
                    values.append(_canonical_array(value, field))
            elif field == "base_dn":
                if value is not None and not isinstance(value, str):
                    raise policy_error("base_dn must be null or a string")
                values.append(value)
        return tuple.__new__(cls, tuple(values))

    def __getattr__(self, name: str) -> Any:
        if name in _FIELDS:
            return tuple.__getitem__(self, _FIELDS.index(name))
        raise AttributeError(name)

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("LdapPolicy is immutable")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("LdapPolicy is immutable")

    def replace(self, **overrides: Any) -> "LdapPolicy":
        values = self.as_dict()
        values.update(overrides)
        return LdapPolicy(**values)

    def as_dict(self) -> Dict[str, Any]:
        return {field: tuple.__getitem__(self, _FIELDS.index(field)) for field in _FIELDS}

    def __repr__(self) -> str:
        inner = ", ".join(field + "=" + repr(tuple.__getitem__(self, _FIELDS.index(field))) for field in _FIELDS)
        return "LdapPolicy(" + inner + ")"


_BASE_FIELDS = {
    "max_length": 4096,
    "max_depth": 8,
    "max_clauses": 32,
    "max_wildcards": 4,
    "max_findings": 50,
    "allow_leading_wildcard": False,
    "allow_extensible_match": False,
    "allow_dn_attributes": False,
    "allowed_matching_rules": None,
    "denied_matching_rules": LDAPCAGE_DANGEROUS_MATCHING_RULES,
    "allowed_attributes": None,
    "denied_attributes": LDAPCAGE_SENSITIVE_ATTRIBUTES,
    "sensitive_attributes": LDAPCAGE_SENSITIVE_ATTRIBUTES,
    "block_tautologies": True,
    "block_wildcard_only": True,
    "block_sensitive_attributes": True,
    "max_dn_length": 1024,
    "max_dn_rdns": 32,
    "max_dn_multivalued": 2,
    "max_dn_value_length": 256,
    "allow_multivalued_rdn": True,
    "base_dn": None,
    "allow_cleartext_ldap": False,
    "allow_ldapi": False,
    "allow_missing_url_host": False,
    "allow_url_extensions": False,
    "max_url_length": 2048,
    "max_url_attributes": 64,
    "allow_private_hosts": False,
    "allow_loopback_hosts": False,
    "allow_link_local_hosts": False,
    "allow_cloud_metadata": False,
    "allow_credentials_in_url": False,
}


def _preset(name: str, overrides: Mapping[str, Any]) -> LdapPolicy:
    fields = dict(_BASE_FIELDS)
    fields.update(overrides)
    fields["name"] = name
    return LdapPolicy(**fields)


STRICT_POLICY = _preset("strict", {})
AUTH_POLICY = _preset("auth", {
    "max_length": 2048,
    "max_depth": 4,
    "max_clauses": 8,
    "max_wildcards": 1,
    "max_dn_rdns": 16,
    "allow_multivalued_rdn": False,
})
SEARCH_POLICY = _preset("search", {
    "max_length": 8192,
    "max_depth": 10,
    "max_clauses": 100,
    "max_wildcards": 10,
    "denied_attributes": (),
    "block_sensitive_attributes": False,
    "max_dn_rdns": 48,
    "max_dn_multivalued": 4,
    "allow_url_extensions": True,
})
DIRECTORY_POLICY = _preset("directory", {
    "max_length": 16384,
    "max_depth": 16,
    "max_clauses": 250,
    "max_wildcards": 25,
    "allow_leading_wildcard": True,
    "allow_extensible_match": True,
    "allow_dn_attributes": True,
    "denied_attributes": (),
    "block_sensitive_attributes": False,
    "max_dn_length": 4096,
    "max_dn_rdns": 96,
    "max_dn_multivalued": 8,
    "max_dn_value_length": 1024,
    "max_url_length": 4096,
    "max_url_attributes": 256,
    "allow_url_extensions": True,
})


POLICY_PRESETS = MappingProxyType({
    "strict": STRICT_POLICY,
    "auth": AUTH_POLICY,
    "search": SEARCH_POLICY,
    "directory": DIRECTORY_POLICY,
})


def get_policy(name: Any = "strict") -> LdapPolicy:
    """Return a named immutable policy preset."""
    if isinstance(name, LdapPolicy):
        return name
    if not isinstance(name, str):
        raise policy_error("policy preset name must be a string")
    key = name.lower()
    if key not in POLICY_PRESETS:
        raise policy_error("unknown LDAP policy preset", {"preset": name})
    return POLICY_PRESETS[key]


def create_policy(options: Any = None) -> LdapPolicy:
    """Create a policy from a preset name, policy, or override mapping."""
    if options is None:
        return STRICT_POLICY
    if isinstance(options, LdapPolicy):
        return options
    preset_name = "strict"
    overrides: Dict[str, Any] = {}
    if isinstance(options, str):
        preset_name = options
    elif isinstance(options, Mapping):
        overrides = dict(options)
        requested = overrides.get("name")
        if isinstance(requested, str) and requested.lower() in POLICY_PRESETS:
            preset_name = requested.lower()
    else:
        raise policy_error("policy options must be a mapping, preset name, policy, or None")
    base = get_policy(preset_name).as_dict()
    for key, value in overrides.items():
        if key not in _FIELDS:
            raise policy_error("unknown LDAP policy option", {"option": key})
        if key == "name" and isinstance(value, str) and value.lower() in POLICY_PRESETS:
            continue
        base[key] = value
    if "name" not in overrides:
        base["name"] = preset_name
    return LdapPolicy(**base)


def resolve_policy(policy: Any = None) -> LdapPolicy:
    """Resolve optional user policy input to an immutable LdapPolicy."""
    return create_policy(policy)
