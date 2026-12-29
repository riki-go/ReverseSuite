"""Android resources (resources.arsc and compiled XML): the text an app shows or loads."""
from __future__ import annotations

import struct
from typing import Dict, Iterator, List, Tuple

from . import axml

RES_TABLE_TYPE = 0x0002
RES_TABLE_PACKAGE_TYPE = 0x0200
RES_TABLE_TYPE_TYPE = 0x0201
MAX_ENTRIES = 2000000


def _chunks(data: bytes, at: int, end: int) -> Iterator[Tuple[int, int, int, int]]:
    """(type, header size, start, size) of the chunks in a range."""
    while at + 8 <= end:
        kind, header, size = struct.unpack_from("<HHI", data, at)
        if size < 8 or header < 8 or at + size > end:
            raise axml.AxmlError("arsc.chunk.truncated", "resource chunk runs past the end")
        yield kind, header, at, size
        at += size


def _qualifier(data: bytes, at: int) -> str:
    """Language and region of a resource configuration, '' for the default one."""
    if struct.unpack_from("<I", data, at)[0] < 12:
        return ""
    language, region = data[at + 8:at + 10], data[at + 10:at + 12]
    if not language[0] or language[0] & 0x80:  # packed three-letter codes are left out
        return ""
    text = language.decode("latin-1")
    return text + ("-" + region.decode("latin-1") if region[0] and not region[0] & 0x80 else "")


def _offsets(data: bytes, table: int, count: int, flags: int) -> Iterator[int]:
    """Entry offsets of a type chunk, relative to its first entry."""
    if flags & 1:  # sparse: (index, offset / 4)
        for i in range(count):
            yield struct.unpack_from("<HH", data, table + i * 4)[1] * 4
    elif flags & 2:  # 16-bit offsets
        for value in struct.unpack_from("<%dH" % count, data, table):
            if value != 0xFFFF:
                yield value * 4
    else:
        for value in struct.unpack_from("<%dI" % count, data, table):
            if value != axml.NO_INDEX:
                yield value


def strings(data: bytes) -> List[Tuple[str, str]]:
    """(name, text) of every string value, e.g. ('string/app_name', 'Demo') or ('string/hi (th)', ...)."""
    kind, header, _total = struct.unpack_from("<HHI", data, 0)
    if kind != RES_TABLE_TYPE:
        raise axml.AxmlError("arsc.header.magic", "not a compiled resource table")
    pool: List[str] = []
    out: Dict[Tuple[str, str], None] = {}
    for kind, chunk_header, at, size in _chunks(data, header, len(data)):
        if kind == axml.RES_STRING_POOL_TYPE and not pool:
            pool = axml._read_string_pool(data, at, chunk_header, size)
        elif kind == RES_TABLE_PACKAGE_TYPE:
            _package(data, at, chunk_header, size, pool, out)
    return list(out)


def _package(data: bytes, at: int, header: int, size: int, pool: List[str], out) -> None:
    pools: Dict[int, List[str]] = {}
    types_at, _last, keys_at = struct.unpack_from("<III", data, at + 268)
    for kind, chunk_header, start, length in _chunks(data, at + header, at + size):
        if kind == axml.RES_STRING_POOL_TYPE:
            pools[start - at] = axml._read_string_pool(data, start, chunk_header, length)
        elif kind == RES_TABLE_TYPE_TYPE:
            types, keys = pools.get(types_at, []), pools.get(keys_at, [])
            type_id, flags, _reserved, count, entries = struct.unpack_from("<BBHII", data, start + 8)
            if count > MAX_ENTRIES:
                raise axml.AxmlError("arsc.entry.cap_exceeded", "too many resource entries")
            type_name = types[type_id - 1] if 0 < type_id <= len(types) else "?"
            language = _qualifier(data, start + 20)
            suffix = " (%s)" % language if language else ""
            for offset in _offsets(data, start + chunk_header, count, flags):
                for key, value in _values(data, start + entries + offset, start + length):
                    if value < len(pool) and pool[value]:
                        name = keys[key] if key < len(keys) else "?"
                        out["%s/%s%s" % (type_name, name, suffix), pool[value]] = None


def _values(data: bytes, at: int, end: int) -> List[Tuple[int, int]]:
    """(key index, string index) for the string values of one entry."""
    if at + 8 > end:
        return []
    size, flags, key = struct.unpack_from("<HHI", data, at)
    if flags & 8:  # compact entry: key in `size`, value type in the high byte of `flags`
        return [(size, key)] if flags >> 8 == axml.TYPE_STRING else []
    if not flags & 1:
        if at + size + 8 > end:
            return []
        kind, value = struct.unpack_from("<xxxBI", data, at + size)
        return [(key, value)] if kind == axml.TYPE_STRING else []
    count = struct.unpack_from("<I", data, at + 12)[0] if at + 16 <= end else 0
    out = []
    for item in range(at + size, min(at + size + count * 12, end - 11), 12):
        kind, value = struct.unpack_from("<xxxBI", data, item + 4)
        if kind == axml.TYPE_STRING:
            out.append((key, value))
    return out


def xml_strings(data: bytes) -> List[Tuple[str, str]]:
    """(tag@attribute, text) for the string attributes of a compiled XML file."""
    pool: List[str] = []
    out: Dict[Tuple[str, str], None] = {}
    for kind, header, at, size in _chunks(data, struct.unpack_from("<H", data, 2)[0], len(data)):
        if kind == axml.RES_STRING_POOL_TYPE and not pool:
            pool = axml._read_string_pool(data, at, header, size)
        elif kind == axml.RES_XML_START_ELEMENT_TYPE:
            tag, attributes = axml._parse_start_element(data, at, header, pool)
            for name, value in attributes.items():
                if isinstance(value, str) and value and not value.startswith("@0x"):
                    out["%s@%s" % (tag, name), value] = None
    return list(out)
