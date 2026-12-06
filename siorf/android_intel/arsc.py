"""
Resolver for resources.arsc (AOSP ResourceTypes.h): looks up one resource id
across its configurations and follows reference chains.

Only what a manifest needs is decoded: simple values (boolean, integer, string,
reference). Bag resources (styles, arrays, plurals) are not simple values and
resolve to nothing.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from siorf.android_intel.axml import (
    AXMLError, RES_STRING_POOL, StringPool, TYPE_DYNAMIC_REFERENCE, TYPE_INT_BOOLEAN,
    TYPE_INT_DEC, TYPE_INT_HEX, TYPE_REFERENCE, TYPE_STRING, read_chunk_header,
)

RES_TABLE = 0x0002
RES_TABLE_PACKAGE = 0x0200
RES_TABLE_TYPE = 0x0201

FLAG_SPARSE = 0x01
FLAG_OFFSET16 = 0x02
ENTRY_COMPLEX = 0x0001
ENTRY_COMPACT = 0x0008
NO_ENTRY = 0xFFFFFFFF
MAX_REFERENCE_DEPTH = 20


@dataclass(frozen=True)
class Variant:
    is_default: bool
    sdk_version: int
    value_type: int
    data: int


@dataclass
class Resolution:
    """Outcome of resolving a resource. `value` is None when unresolved."""

    value: Any = None
    resolved: bool = False
    config_dependent: bool = False
    reason: str = ""


class ResourceTable:
    def __init__(self, data: bytes) -> None:
        self._data = data
        self._strings: Optional[StringPool] = None
        # (package id, type id) -> [(chunk offset, header size, chunk size)]
        self._types: Dict["tuple[int, int]", List["tuple[int, int, int]"]] = {}
        self._parse()

    def _parse(self) -> None:
        data = self._data
        chunk_type, header_size, size = read_chunk_header(data, 0, len(data))
        if chunk_type != RES_TABLE:
            raise AXMLError("Not a resource table")
        cursor = header_size
        while cursor + 8 <= size:
            kind, header, length = read_chunk_header(data, cursor, size)
            if kind == RES_STRING_POOL and self._strings is None:
                self._strings = StringPool(data, cursor)
            elif kind == RES_TABLE_PACKAGE:
                self._parse_package(cursor, header, length)
            cursor += length

    def _parse_package(self, offset: int, header_size: int, size: int) -> None:
        if header_size < 12:
            raise AXMLError("Truncated resource package")
        package_id = struct.unpack_from("<I", self._data, offset + 8)[0]
        cursor = offset + header_size
        end = offset + size
        while cursor + 8 <= end:
            kind, header, length = read_chunk_header(self._data, cursor, end)
            if kind == RES_TABLE_TYPE and header >= 24:
                type_id = self._data[cursor + 8]
                self._types.setdefault((package_id, type_id), []).append((cursor, header, length))
            cursor += length

    def variants(self, resource_id: int) -> List[Variant]:
        package_id = (resource_id >> 24) & 0xFF
        type_id = (resource_id >> 16) & 0xFF
        entry_id = resource_id & 0xFFFF
        found = []
        for offset, header, size in self._types.get((package_id, type_id), []):
            variant = self._read_entry(offset, header, size, entry_id)
            if variant:
                found.append(variant)
        return found

    def _read_entry(self, offset: int, header: int, size: int, entry_id: int) -> Optional[Variant]:
        data = self._data
        end = offset + size
        flags = data[offset + 9]
        count, entries_start = struct.unpack_from("<II", data, offset + 12)
        table = offset + header

        entry_offset: Optional[int] = None
        if flags & FLAG_SPARSE:
            for index in range(count):
                at = table + index * 4
                if at + 4 > end:
                    return None
                key, value = struct.unpack_from("<HH", data, at)
                if key == entry_id:
                    entry_offset = value * 4
                    break
        elif entry_id < count:
            if flags & FLAG_OFFSET16:
                at = table + entry_id * 2
                if at + 2 > end:
                    return None
                value = struct.unpack_from("<H", data, at)[0]
                entry_offset = None if value == 0xFFFF else value * 4
            else:
                at = table + entry_id * 4
                if at + 4 > end:
                    return None
                value = struct.unpack_from("<I", data, at)[0]
                entry_offset = None if value == NO_ENTRY else value
        if entry_offset is None:
            return None

        at = offset + entries_start + entry_offset
        if at + 8 > end:
            return None
        entry_size, entry_flags, key = struct.unpack_from("<HHI", data, at)
        if entry_flags & ENTRY_COMPACT:
            value_type, value = entry_flags >> 8, key
        elif entry_flags & ENTRY_COMPLEX:
            return None
        else:
            value_at = at + entry_size
            if value_at + 8 > end:
                return None
            _, _, value_type, value = struct.unpack_from("<HBBI", data, value_at)

        # ResTable_config starts at +20; every byte after its size field is zero
        # for the default configuration. sdkVersion sits 24 bytes in.
        config_size = struct.unpack_from("<I", data, offset + 20)[0]
        config_end = min(offset + 20 + config_size, offset + header)
        is_default = not any(data[offset + 24:config_end])
        sdk = struct.unpack_from("<H", data, offset + 44)[0] if config_size >= 28 else 0
        return Variant(is_default, sdk, value_type, value)

    def resolve(self, resource_id: int) -> Resolution:
        return self._resolve(resource_id, set())

    def _resolve(self, resource_id: int, seen: set) -> Resolution:
        label = f"@0x{resource_id:08x}"
        if (resource_id >> 24) & 0xFF == 0x01:
            return Resolution(reason=f"{label} is a framework resource, not shipped in the APK")
        if resource_id in seen or len(seen) >= MAX_REFERENCE_DEPTH:
            return Resolution(reason=f"{label} is part of a reference cycle")
        variants = self.variants(resource_id)
        if not variants:
            return Resolution(reason=f"{label} has no value in resources.arsc")

        outcomes = []
        for variant in variants:
            if variant.value_type in (TYPE_REFERENCE, TYPE_DYNAMIC_REFERENCE):
                nested = self._resolve(variant.data, seen | {resource_id})
                if not nested.resolved:
                    return nested
                outcomes.append((variant, nested.value, nested.config_dependent))
            else:
                value = self._value(variant)
                if value is None:
                    return Resolution(reason=f"{label} has an unsupported value type")
                outcomes.append((variant, value, False))

        chosen = next((item for item in outcomes if item[0].is_default), outcomes[0])
        differs = any(value != chosen[1] or nested for _, value, nested in outcomes)
        reason = ""
        if differs:
            reason = f"{label} differs between device configurations; default configuration shown"
        return Resolution(chosen[1], True, differs, reason)

    def _value(self, variant: Variant) -> Any:
        if variant.value_type == TYPE_INT_BOOLEAN:
            return bool(variant.data)
        if variant.value_type in (TYPE_INT_DEC, TYPE_INT_HEX):
            return variant.data
        if variant.value_type == TYPE_STRING and self._strings is not None:
            return self._strings.get(variant.data)
        return None
