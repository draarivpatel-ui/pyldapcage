"""Internal immutable conversion helpers."""

from __future__ import annotations

from types import MappingProxyType
from typing import Any, Mapping

_SCALAR_TYPES = (str, bytes, bool, int, float, type(None))


def freeze_value(value: Any, depth: int = 0) -> Any:
    """Return an immutable, deterministic representation of a small value."""
    if getattr(type(value), "_pyldapcage_immutable_record", False):
        return value
    if depth > 16:
        return "<nested>"
    if isinstance(value, _SCALAR_TYPES):
        return value
    if isinstance(value, bytearray):
        if len(value) > 4096:
            return "<bytearray:" + str(len(value)) + ">"
        return bytes(value)
    if isinstance(value, memoryview):
        try:
            byte_length = value.nbytes
            supported = value.ndim == 1 and value.c_contiguous and value.format in ("B", "b", "c")
        except (TypeError, ValueError):
            return "<memoryview:unreadable>"
        if byte_length > 4096:
            return "<memoryview:" + str(byte_length) + ">"
        if not supported:
            return "<memoryview:unsupported>"
        try:
            return value.tobytes()
        except (TypeError, ValueError):
            return "<memoryview:unreadable>"
    if isinstance(value, Mapping):
        items = []
        for key in sorted(value.keys(), key=lambda item: str(item)):
            frozen_key = freeze_value(key, depth + 1)
            if not isinstance(frozen_key, (str, int, bool, float, bytes, type(None))):
                frozen_key = str(frozen_key)
            items.append((frozen_key, freeze_value(value[key], depth + 1)))
        return MappingProxyType(dict(items))
    if isinstance(value, (list, tuple)):
        return tuple(freeze_value(item, depth + 1) for item in value)
    if isinstance(value, (set, frozenset)):
        return tuple(sorted((freeze_value(item, depth + 1) for item in value), key=repr))
    return "<" + type(value).__name__ + ">"


def immutable_mapping(mapping: Mapping[str, Any]) -> Mapping[str, Any]:
    """Copy a small mapping into a read-only mapping with immutable values."""
    return MappingProxyType({str(key): freeze_value(value) for key, value in mapping.items()})
