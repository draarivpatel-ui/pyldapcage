"""Immutable public result types for pyldapcage."""

from __future__ import annotations

from typing import Any, Dict, Mapping, Optional, Tuple

from ._freeze import freeze_value

_FAST_IMMUTABLE_TYPES = (str, bytes, bool, int, float, type(None))


def _freeze_field(value: Any) -> Any:
    if type(value) in _FAST_IMMUTABLE_TYPES or getattr(type(value), "_pyldapcage_immutable_record", False):
        return value
    return freeze_value(value)


class ImmutableRecord(tuple):
    """Tuple-backed immutable record with attribute and string-key access."""

    __slots__ = ()
    _pyldapcage_immutable_record = True
    _fields: Tuple[str, ...] = ()
    _defaults: Mapping[str, Any] = {}

    def __new__(cls, *args: Any, **kwargs: Any) -> "ImmutableRecord":
        if len(args) > len(cls._fields):
            raise TypeError(type(cls).__name__ + " received too many positional values")
        values: Dict[str, Any] = dict(cls._defaults)
        for index, value in enumerate(args):
            values[cls._fields[index]] = value
        for key, value in kwargs.items():
            if key not in cls._fields:
                raise TypeError(type(cls).__name__ + " received unknown field " + key)
            if key in values and len(args) > cls._fields.index(key):
                raise TypeError(type(cls).__name__ + " received duplicate field " + key)
            values[key] = value
        missing = [field for field in cls._fields if field not in values]
        if missing:
            raise TypeError(type(cls).__name__ + " missing field " + missing[0])
        frozen = tuple(_freeze_field(values[field]) for field in cls._fields)
        return tuple.__new__(cls, frozen)

    def __getattr__(self, name: str) -> Any:
        if name in self._fields:
            return tuple.__getitem__(self, self._fields.index(name))
        raise AttributeError(name)

    def __getitem__(self, key: Any) -> Any:
        if isinstance(key, str):
            if key in self._fields:
                return tuple.__getitem__(self, self._fields.index(key))
            raise KeyError(key)
        return tuple.__getitem__(self, key)

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError(type(self).__name__ + " is immutable")

    def __delattr__(self, name: str) -> None:
        raise AttributeError(type(self).__name__ + " is immutable")

    def as_dict(self) -> Dict[str, Any]:
        return {field: getattr(self, field) for field in self._fields}

    def __repr__(self) -> str:
        inner = ", ".join(field + "=" + repr(getattr(self, field)) for field in self._fields)
        return type(self).__name__ + "(" + inner + ")"


class Finding(ImmutableRecord):
    """One immutable security or syntax finding."""

    __slots__ = ()
    _fields = ("code", "severity", "message", "offset", "attribute", "component", "detail")
    _defaults = {"offset": None, "attribute": None, "component": None, "detail": None}


class Stats(ImmutableRecord):
    """Finding budget accounting for an audit."""

    __slots__ = ()
    _fields = ("findings_total", "findings_returned", "findings_capped", "suppressed_findings")


class FilterMetrics(ImmutableRecord):
    """Structural metrics for a parsed RFC 4515 filter."""

    __slots__ = ()
    _fields = (
        "length",
        "depth",
        "clauses",
        "wildcards",
        "extensible_matches",
        "presence_filters",
        "substring_filters",
        "comparisons",
    )


class FilterNode(ImmutableRecord):
    """Immutable node in a parsed RFC 4515 filter tree."""

    __slots__ = ()
    _fields = (
        "type",
        "start",
        "end",
        "children",
        "attribute",
        "attribute_key",
        "operator",
        "raw_value",
        "value",
        "valid_utf8",
        "value_bytes",
        "value_start",
        "value_end",
        "wildcard_count",
        "initial",
        "middle",
        "final",
        "value_pieces",
        "decoded_pieces",
        "dn_attributes",
        "matching_rule",
        "matching_rule_key",
    )
    _defaults = {
        "children": (),
        "attribute": None,
        "attribute_key": None,
        "operator": None,
        "raw_value": None,
        "value": None,
        "valid_utf8": True,
        "value_bytes": b"",
        "value_start": None,
        "value_end": None,
        "wildcard_count": 0,
        "initial": None,
        "middle": (),
        "final": None,
        "value_pieces": (),
        "decoded_pieces": (),
        "dn_attributes": False,
        "matching_rule": None,
        "matching_rule_key": None,
    }


class ParsedFilter(ImmutableRecord):
    """Immutable parsed RFC 4515 filter."""

    __slots__ = ()
    _fields = ("source", "root", "metrics")


class FilterAuditResult(ImmutableRecord):
    """Immutable filter audit report."""

    __slots__ = ()
    _fields = ("safe", "findings", "metrics", "policy", "stats")


class DnMetrics(ImmutableRecord):
    """Structural metrics for a parsed RFC 4514 distinguished name."""

    __slots__ = ()
    _fields = ("length", "rdn_count", "multivalued_rdns", "max_components", "hex_values")


class RdnComponent(ImmutableRecord):
    """One attribute type and value assertion inside an RDN."""

    __slots__ = ()
    _fields = (
        "attribute",
        "attribute_key",
        "raw_value",
        "value",
        "valid_utf8",
        "value_bytes",
        "value_hex",
        "hex_value",
        "start",
        "value_start",
        "end",
    )


class Rdn(ImmutableRecord):
    """One relative distinguished name."""

    __slots__ = ()
    _fields = ("type", "components", "start", "end")


class ParsedDn(ImmutableRecord):
    """Immutable parsed RFC 4514 distinguished name."""

    __slots__ = ()
    _fields = ("dn", "rdns", "canonical", "metrics")


class DnAuditResult(ImmutableRecord):
    """Immutable distinguished-name audit report."""

    __slots__ = ()
    _fields = ("safe", "findings", "metrics", "policy", "stats", "canonical")


class LdapUrlExtension(ImmutableRecord):
    """One RFC 4516 URL extension."""

    __slots__ = ()
    _fields = ("critical", "type", "value")


class HostInfo(ImmutableRecord):
    """Offline classification of an LDAP URL host literal or name."""

    __slots__ = ()
    _fields = (
        "category",
        "label",
        "host",
        "literal",
        "canonical_ipv4",
        "noncanonical_ipv4",
        "embedded_ipv4",
    )
    _defaults = {"literal": None, "canonical_ipv4": None, "noncanonical_ipv4": False, "embedded_ipv4": False}


class ParsedLdapUrl(ImmutableRecord):
    """Immutable parsed LDAP URL."""

    __slots__ = ()
    _fields = (
        "scheme",
        "host",
        "port",
        "credentials",
        "host_info",
        "dn",
        "attributes",
        "scope",
        "filter",
        "extensions",
    )


class UrlMetrics(ImmutableRecord):
    """Structural metrics for an LDAP URL audit."""

    __slots__ = ()
    _fields = ("length", "attributes", "extensions", "has_explicit_filter", "host_category", "scheme")
    _defaults = {"attributes": 0, "extensions": 0, "has_explicit_filter": False, "host_category": None, "scheme": None}


class UrlSummary(ImmutableRecord):
    """Safe immutable summary of a parsed LDAP URL."""

    __slots__ = ()
    _fields = ("scheme", "host", "port", "dn", "attributes", "scope", "has_explicit_filter", "extensions")


class UrlAuditResult(ImmutableRecord):
    """Immutable LDAP URL audit report."""

    __slots__ = ()
    _fields = ("safe", "findings", "metrics", "url", "policy", "stats")


def make_finding(
    code: str,
    severity: str,
    message: str,
    offset: Optional[int] = None,
    attribute: Optional[str] = None,
    component: Optional[str] = None,
    detail: Optional[Mapping[str, Any]] = None,
) -> Finding:
    return Finding(
        code=code,
        severity=severity,
        message=message,
        offset=offset,
        attribute=attribute,
        component=component,
        detail=detail,
    )
