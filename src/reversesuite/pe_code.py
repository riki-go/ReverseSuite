"""Code discovery for PE files: architecture, start tables and honest gaps.

`survey` is the single entry point for the CLI, the API and the call graph, so
they all list the same functions. Besides the code sweep it reads the tables the
linker writes for the OS, which name real function starts:

- the exception directory (.pdata) on x64 and ARM64
- the Control Flow Guard table (functions whose address is taken)
- base relocations in data sections (vtables, callback tables) on x86
"""
from __future__ import annotations

import bisect
import struct
from dataclasses import dataclass, field
from typing import List, Optional, Set, Tuple

from . import disasm, functions, loader, schema

DIR_EXCEPTION = 3
DIR_BASERELOC = 5
DIR_LOAD_CONFIG = 10
DIR_CLR = 14
UNW_FLAG_CHAININFO = 4
RELOC_HIGHLOW = 3
COMIMAGE_ILONLY = 1
MAX_TABLE_ENTRIES = 1000000
IMAGE_SCN_MEM_EXECUTE = 0x20000000

Range = Tuple[int, Optional[int]]


@dataclass
class Survey:
    arch: Optional[str]
    text: bytes = b""
    functions: List[functions.Function] = field(default_factory=list)
    diagnostics: List[schema.Diagnostic] = field(default_factory=list)
    degraded: bool = False
    # False when the bytes are not native code we can follow (packed, .NET IL, no code).
    native: bool = True

    @property
    def graph_supported(self) -> bool:
        return self.native and self.arch in ("x86", "x64")


class _Image:
    """RVA reads against the raw section data."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.sections = sorted((s for s in loader.sections(data) if s.raw_size),
                               key=lambda s: s.virtual_address)
        self._starts = [s.virtual_address for s in self.sections]

    def offset(self, rva: int, size: int = 1) -> Optional[int]:
        at = bisect.bisect_right(self._starts, rva) - 1
        if at < 0:
            return None
        sec = self.sections[at]
        if rva + size > sec.virtual_address + sec.raw_size:
            return None
        off = sec.raw_ptr + rva - sec.virtual_address
        return off if off + size <= len(self.data) else None

    def u32(self, rva: int) -> Optional[int]:
        off = self.offset(rva, 4)
        return None if off is None else struct.unpack_from("<I", self.data, off)[0]

    def table(self, rva: int, size: int) -> bytes:
        """Bytes of a table, cut at the end of its section."""
        at = bisect.bisect_right(self._starts, rva) - 1
        if at < 0 or size <= 0:
            return b""
        sec = self.sections[at]
        delta = rva - sec.virtual_address
        if delta >= sec.raw_size:
            return b""
        begin = sec.raw_ptr + delta
        return self.data[begin:begin + min(size, sec.raw_size - delta)]


def _directory(data: bytes, index: int) -> Tuple[int, int]:
    return loader._data_dir(data, struct.unpack_from("<I", data, 0x3C)[0], index)


def unwind_ranges(data: bytes, image: _Image, arch: Optional[str]) -> Tuple[List[Range], List[Range]]:
    """(function starts, continuation fragments) as RVAs from the exception directory."""
    rva, size = _directory(data, DIR_EXCEPTION)
    starts: List[Range] = []
    fragments: List[Range] = []
    if not rva or arch not in ("x64", "arm64"):
        return starts, fragments
    table = image.table(rva, size)
    if arch == "x64":
        for i in range(min(len(table) // 12, MAX_TABLE_ENTRIES)):
            begin, end, info = struct.unpack_from("<III", table, i * 12)
            if not begin or end <= begin:
                continue
            off = image.offset(info) if not info & 1 else None  # odd = points at another entry
            chained = off is None or bool(data[off] >> 3 & UNW_FLAG_CHAININFO)
            (fragments if chained else starts).append((begin, end - begin))
        return starts, fragments
    for i in range(min(len(table) // 8, MAX_TABLE_ENTRIES)):
        begin, info = struct.unpack_from("<II", table, i * 8)
        if not begin:
            continue
        flag = info & 3
        if flag == 0:
            word = image.u32(info)
            length = (word & 0x3FFFF) * 4 if word is not None else 0
        else:
            length = (info >> 2 & 0x7FF) * 4
        (fragments if flag == 2 else starts).append((begin, length or None))
    return starts, fragments


def guard_targets(data: bytes, image: _Image) -> List[int]:
    """RVAs in the Control Flow Guard function table (valid indirect call targets)."""
    rva, _size = _directory(data, DIR_LOAD_CONFIG)
    if not rva:
        return []
    declared = image.u32(rva) or 0
    if loader.pointer_size(data) == 8:
        table_at, needed, fmt = 128, 148, "<QQI"
    else:
        table_at, needed, fmt = 80, 92, "<III"
    off = image.offset(rva, needed)
    if declared < needed or off is None:
        return []
    table_va, count, flags = struct.unpack_from(fmt, data, off + table_at)
    if not table_va or not count:
        return []
    stride = 4 + (flags >> 28)
    count = min(count, MAX_TABLE_ENTRIES)
    table = image.table(table_va - loader.image_base(data), count * stride)
    return [struct.unpack_from("<I", table, i * stride)[0]
            for i in range(min(count, len(table) // stride))]


def relocated_pointers(data: bytes, image: _Image) -> List[Tuple[int, int]]:
    """(RVA of the pointer, RVA it points at) for every 32-bit base relocation."""
    rva, size = _directory(data, DIR_BASERELOC)
    if not rva:
        return []
    table = image.table(rva, size)
    base = loader.image_base(data)
    out: List[Tuple[int, int]] = []
    pos = 0
    while pos + 8 <= len(table):
        page, block = struct.unpack_from("<II", table, pos)
        if block < 8:
            break
        for at in range(pos + 8, min(pos + block, len(table)) - 1, 2):
            item = struct.unpack_from("<H", table, at)[0]
            if item >> 12 != RELOC_HIGHLOW:
                continue
            where = page + (item & 0xFFF)
            value = image.u32(where)
            if value is not None and value >= base:
                out.append((where, value - base))
        pos += block
    return out


def relocated_code_pointers(data: bytes, image: _Image, code: loader.Section) -> List[int]:
    """RVAs into the code section that relocated pointers in data sections hold (x86)."""
    span = range(code.virtual_address, code.virtual_address + code.raw_size)
    # Pointers inside the code are operands and jump tables.
    return sorted({value for where, value in relocated_pointers(data, image)
                   if where not in span and value in span})


def _after_padding(text: bytes, off: int) -> bool:
    """A pointer may also name a label inside a function (exception handlers, switch
    cases); a function start is aligned and follows padding or a return."""
    return off % 16 == 0 and (off == 0 or text[off - 1] in (0xCC, 0x90, 0xC3)
                              or (off >= 3 and text[off - 3] == 0xC2))


def is_il_only(data: bytes, image: _Image) -> bool:
    rva, _size = _directory(data, DIR_CLR)
    flags = image.u32(rva + 16) if rva else None
    return flags is not None and bool(flags & COMIMAGE_ILONLY)


def _info(code: str, message: str, severity: str = "info", **details) -> schema.Diagnostic:
    return schema.Diagnostic(code, message, severity, details)


def survey(data: bytes, max_bytes: Optional[int] = functions.MAX_FUNCTION_TEXT_BYTES,
           limit_bytes: int = 0, use_guard: bool = True) -> Survey:
    """Find the functions of a PE file and say what could not be analysed."""
    arch = loader.arch(data)
    code = loader.code_section(data)
    if code is None:
        return Survey(arch, native=False, diagnostics=[
            _info("pe.code.missing", "no native code section; functions and calls not analysed")])
    text = data[code.raw_ptr:code.raw_ptr + code.raw_size]
    out = Survey(arch, text)
    image = _Image(data)
    packed = loader.packer_hint(data, loader.sections(data))
    if packed:
        out.native, out.degraded = False, True
        out.diagnostics.append(_info(
            "pe.packed", "file is packed with %s: the real code and strings are compressed; "
            "unpack it first, then analyse the result" % packed, "warn", packer=packed))
        return out
    if arch is None:
        out.native, out.degraded = False, True
        out.diagnostics.append(_info("pe.machine.unsupported",
                                     "code for this machine type is not disassembled", "warn"))
        return out
    if is_il_only(data, image):
        out.native = False
        out.diagnostics.append(_info(
            "pe.dotnet.il", ".NET assembly: IL code, its metadata and its string literals are not "
            "analysed; use a .NET decompiler for those", "warn"))
        return out
    if limit_bytes:
        text = out.text = text[:limit_bytes]

    others = [s for s in loader.sections(data)
              if s.characteristics & IMAGE_SCN_MEM_EXECUTE and s.index != code.index]
    extra = sum(min(s.raw_size, s.virtual_size or s.raw_size) for s in others)
    if extra * 20 > len(text):
        out.diagnostics.append(_info(
            "pe.code.partial", "only %s is analysed; other code sections: %s" % (
                code.name, ", ".join(s.name for s in others)),
            analysed=code.name, other_bytes=extra))

    base = disasm.BASE_ADDRESS
    limit = base + len(text)

    def norm(rva: int) -> int:
        return base + rva - code.virtual_address

    def inside(items: List[Range]) -> List[Range]:
        return [(norm(rva), size) for rva, size in items if base <= norm(rva) < limit]

    starts, fragments = (inside(part) for part in unwind_ranges(data, image, arch))
    pointers = {addr for addr in map(norm, guard_targets(data, image) if use_guard else [])
                if base <= addr < limit}
    if arch == "x86":
        for addr in map(norm, relocated_code_pointers(data, image, code)):
            if addr < limit and _after_padding(text, addr - base):
                pointers.add(addr)
    if functions.skip_reason(len(text), max_bytes):
        out.diagnostics.append(_info(
            functions.FUNCTION_SKIP_TEXT_TOO_LARGE,
            "function discovery skipped", text_bytes=len(text), cap=max_bytes))
        return out
    found = functions.discover(text, exports=loader.export_addresses(data),
                               entry=functions.entry_point(data), max_bytes=max_bytes, arch=arch,
                               pointers=sorted(pointers))
    if starts:
        found = functions.refine(found, starts, limit, fragments)
    if arch == "x86":  # read-only data merged into .text can follow padding too
        from . import strings
        taken = [(s.address, s.address + s.length * (2 if s.encoding == "utf16le" else 1))
                 for s in strings.strings_in_code(data)]
        lows = [low for low, _high in taken]

        def is_text(fn: functions.Function) -> bool:
            at = bisect.bisect_right(lows, fn.start) - 1
            return (at >= 0 and fn.start < taken[at][1]
                    and set(fn.sources) <= functions.GUESSED | {"pointer"})

        found = [fn for fn in found if not is_text(fn)]
    out.functions = found
    return out


def graph_diagnostics(result: Survey, valueflow: bool = False) -> List[schema.Diagnostic]:
    """Say so when calls or string references are missing for the architecture."""
    if not result.native:
        return []
    if result.arch not in ("x86", "x64"):
        return [_info("pe.graph.unsupported_arch",
                      "call graph and string references are not available for %s" % result.arch,
                      "warn", arch=result.arch)]
    if valueflow and result.arch != "x64":
        return [_info("pe.valueflow.unsupported_arch",
                      "value-flow pass runs on x64 only; indirect calls stay unresolved", arch=result.arch)]
    return []
