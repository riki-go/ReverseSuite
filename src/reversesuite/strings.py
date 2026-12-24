"""String extraction (M1b): ASCII and UTF-16LE runs with addresses and xrefs.

Address space follows the disassembler: the image is normalised so that .text
maps to BASE_ADDRESS (0x1000), i.e. addr = 0x1000 + (rva - text_rva).

Scope (M1b): printable ASCII / UTF-16LE runs of at least MIN_LENGTH characters,
restricted to sections without IMAGE_SCN_MEM_EXECUTE. Xrefs are direct
rip-relative and immediate references found by static decoding of .text.
"""
from __future__ import annotations

import bisect
import re
import struct
from dataclasses import dataclass, field, replace
from concurrent.futures import ProcessPoolExecutor
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

import capstone

from . import disasm, loader, rules, schema

MIN_LENGTH = 4
ASCII_PRINTABLE = frozenset(list(range(0x20, 0x7F)) + [0x09])
IMAGE_SCN_MEM_EXECUTE = 0x20000000
MAX_STRINGS = 200000
XREF_TAIL = 15
XREF_WORKERS_DEFAULT = 6
MAX_XREF_TEXT_BYTES = 32 * 1024 * 1024
XREF_SKIP_TEXT_TOO_LARGE = "text_too_large_for_xref"


@dataclass(frozen=True)
class ExtractedString:
    address: int
    value: str
    encoding: str
    section: str
    length: int
    xrefs: Tuple[int, ...] = ()
    file_offset: Optional[int] = None


RULE_ASCII = "pe.string.ascii"
RULE_UTF16 = "pe.string.utf16le"
RULE_XREF = "pe.string.xref"


def to_findings(items: Sequence["ExtractedString"], cap: int = 1000,
                rule_ascii: str = RULE_ASCII, rule_utf16: str = RULE_UTF16,
                rule_xref: str = RULE_XREF):
    """AC-14: convert extracted strings into schema findings."""
    out = []
    for item in items:
        rule = rule_ascii if item.encoding == "ascii" else rule_utf16
        # A section that maps below the normalised base (.rodata before .text, the usual
        # ELF layout) yields negative addresses, which the schema refuses: cite the file
        # offset instead. Only a string with neither is dropped.
        below_base = item.address < 0
        if below_base and item.file_offset is None:
            continue
        if below_base:
            evidence = [schema.Evidence(offset=item.file_offset, space="file", xref=None, rule=rule)]
        else:
            evidence = [schema.Evidence(offset=item.address, space="va", xref=None, rule=rule)]
        for site in item.xrefs:
            if site < 0:
                continue
            evidence.append(schema.Evidence(offset=site, space="va",
                                            xref=None if below_base else item.address, rule=rule_xref))
        out.append(schema.Finding(
            kind="string",
            value=item.value,
            confidence_permille=cap,
            level=item.section or "data",
            rule=rule,
            encoding=item.encoding,
            evidence=evidence,
        ))
    return out


def _image_base(data: bytes) -> int:
    e = struct.unpack_from("<I", data, 0x3C)[0]
    magic = struct.unpack_from("<H", data, e + 24)[0]
    field = e + 24 + (28 if magic == 0x10B else 24)
    return struct.unpack_from("<I", data, field)[0] if magic == 0x10B else struct.unpack_from("<Q", data, field)[0]


def data_sections(data: bytes) -> List[loader.Section]:
    """Sections that hold data (executable bit clear) with raw bytes present."""
    out = [s for s in loader.sections(data)
           if s.raw_size and not (s.characteristics & IMAGE_SCN_MEM_EXECUTE)]
    return out


def _text_rva(data: bytes) -> int:
    return loader.code_rva(data)


ASCII_RE = re.compile(rb"[\x20-\x7e\x09]{%d,}" % MIN_LENGTH)
UTF16_RE = re.compile(rb"(?:[\x20-\x7e\x09]\x00){%d,}" % MIN_LENGTH)


def _run_length(blob: bytes, start: int) -> int:
    i = start
    while i < len(blob) and blob[i] in ASCII_PRINTABLE:
        i += 1
    return i - start


def scan_ascii(blob: bytes, base: int, min_length: int = MIN_LENGTH) -> List[Tuple[int, str]]:
    """Maximal printable runs of at least min_length characters, trailing blanks trimmed."""
    out: List[Tuple[int, str]] = []
    if min_length < 1:
        raise ValueError("min_length must be >= 1")
    pattern = ASCII_RE if min_length == MIN_LENGTH else re.compile(rb"[\x20-\x7e\x09]{%d,}" % min_length)
    for m in pattern.finditer(blob):
        start = m.start()
        if start and blob[start - 1] in ASCII_PRINTABLE:
            continue
        value = m.group().decode("latin-1").rstrip(" \t")
        if len(value) >= min_length:
            out.append((base + start, value))
    return out


def scan_utf16le(blob: bytes, base: int, min_length: int = MIN_LENGTH) -> List[Tuple[int, str]]:
    """ASCII-only UTF-16LE runs, even offset relative to the section, maximal."""
    out: List[Tuple[int, str]] = []
    if min_length < 1:
        raise ValueError("min_length must be >= 1")
    pattern = UTF16_RE if min_length == MIN_LENGTH else re.compile(rb"(?:[\x20-\x7e\x09]\x00){%d,}" % min_length)
    for m in pattern.finditer(blob):
        start = m.start()
        if start % 2:
            continue
        if start >= 2 and blob[start - 2] in ASCII_PRINTABLE and blob[start - 1] == 0:
            continue
        value = m.group().decode("utf-16le").rstrip(" \t")
        if len(value) >= min_length:
            out.append((base + start, value))
    return out

def extract(data: bytes, min_length: int = MIN_LENGTH) -> List[ExtractedString]:
    if min_length < 1:
        raise ValueError("min_length must be >= 1")
    text_rva = _text_rva(data)
    result: List[ExtractedString] = []
    for sec in data_sections(data):
        blob = data[sec.raw_ptr:sec.raw_ptr + sec.raw_size]
        if not blob:
            continue
        sec_base = disasm.BASE_ADDRESS + (sec.virtual_address - text_rva)
        used: List[Tuple[int, int]] = []
        for addr, value in scan_ascii(blob, sec_base, min_length):
            result.append(ExtractedString(addr, value, "ascii", sec.name, len(value),
                                          file_offset=sec.raw_ptr + (addr - sec_base)))
            used.append((addr, addr + len(value)))
        for addr, value in scan_utf16le(blob, sec_base, min_length):
            span = (addr, addr + len(value) * 2)
            if any(span[0] < u[1] and u[0] < span[1] for u in used):
                continue
            result.append(ExtractedString(addr, value, "utf16le", sec.name, len(value),
                                          file_offset=sec.raw_ptr + (addr - sec_base)))
        if len(result) >= MAX_STRINGS:
            break
    result.extend(strings_in_code(data, min_length))
    result.sort(key=lambda s: (s.address, s.encoding))
    return result


ASCII_Z = re.compile(rb"([\x20-\x7e\x09]{%d,4096})\x00" % MIN_LENGTH)
UTF16_Z = re.compile(rb"((?:[\x20-\x7e\x09]\x00){%d,4096})\x00\x00" % MIN_LENGTH)
PUSHES = re.compile(rb"[P-W]*[hj]")  # `push reg.. push 0` also reads as text ending in NUL


def strings_in_code(data: bytes, min_length: int = MIN_LENGTH) -> List[ExtractedString]:
    """NUL-terminated strings inside a 32-bit code section that something points at.

    MSVC can merge read-only data into .text. Scanning all of it would report code
    bytes as text, so only targets of relocated pointers are read.
    """
    from . import pe_code
    code = loader.code_section(data)
    if code is None or loader.arch(data) != "x86":
        return []
    out: List[ExtractedString] = []
    end = code.virtual_address + code.raw_size
    base = disasm.BASE_ADDRESS - code.virtual_address
    image = pe_code._Image(data)
    known = set(pe_code.guard_targets(data, image))  # functions, whatever their bytes look like
    known.update(rva - base for rva in loader.export_addresses(data))
    for rva in sorted({value for _where, value in pe_code.relocated_pointers(data, image)} - known):
        if not code.virtual_address <= rva < end:
            continue
        off = code.raw_ptr + rva - code.virtual_address
        stop = code.raw_ptr + code.raw_size
        wide = UTF16_Z.match(data, off, stop)
        match = wide or ASCII_Z.match(data, off, stop)
        if match is None or (not wide and PUSHES.fullmatch(match.group(1))):
            continue
        value = match.group(1).decode("utf-16le" if wide else "latin-1").rstrip(" \t")
        if len(value) >= max(min_length, MIN_LENGTH):
            out.append(ExtractedString(base + rva, value, "utf16le" if wide else "ascii", code.name,
                                       len(value), file_offset=off))
    return out


def _ref_targets(insn: capstone.CsInsn, delta: int = 0, wide: bool = True) -> List[int]:
    """Addresses an instruction refers to. Absolute operands hold image VAs, so
    delta (image VA - normalised address) is taken off them."""
    targets: List[int] = []
    for op in insn.operands:
        if op.type == capstone.x86.X86_OP_MEM:
            if op.mem.base == capstone.x86.X86_REG_RIP:
                targets.append(insn.address + insn.size + op.mem.disp)
            elif not wide:
                # x86 has no rip-relative form: `[reg + table]` names the table too.
                targets.append((op.mem.disp & 0xFFFFFFFF) - delta)
            elif op.mem.base == 0 and op.mem.index == 0:
                targets.append((op.mem.disp & 0xFFFFFFFFFFFFFFFF) - delta)
        elif op.type == capstone.x86.X86_OP_IMM and getattr(op, "imm", 0):
            targets.append((op.imm if wide else op.imm & 0xFFFFFFFF) - delta)
    return targets


def _scan_window(payload) -> Dict[int, List[int]]:
    """Worker: find string references inside one window of .text."""
    blob, base, spans, arch, delta = payload
    starts = [sp[0] for sp in spans]
    engine = disasm.make_engine(arch, detail=True)
    wide = arch != "x86"
    hits: Dict[int, List[int]] = {}
    for insn in disasm.iter_instructions(blob, base, engine, window=len(blob)):
        for target in _ref_targets(insn, delta, wide):
            idx = bisect.bisect_right(starts, target) - 1
            if idx < 0:
                continue
            lo, hi, key = spans[idx]
            if lo <= target < hi:
                bucket = hits.get(key)
                if bucket is None:
                    hits[key] = [insn.address]
                elif insn.address not in bucket:
                    bucket.append(insn.address)
    return hits


def _xref_windows(text: bytes, base: int, spans, window: int = disasm.WINDOW,
                  arch: str = "x64", delta: int = 0) -> Iterable[tuple]:
    """Fixed-size windows with a 15-byte tail so boundary instructions still decode."""
    for start in range(0, len(text), window):
        piece = text[start:start + window + XREF_TAIL]
        yield piece, base + start, spans, arch, delta


def xref_skip_reason(text_bytes: int, max_bytes: Optional[int] = MAX_XREF_TEXT_BYTES) -> Optional[str]:
    """Diagnostic code when the xref pass is skipped, else None."""
    if max_bytes is not None and text_bytes > max_bytes:
        return XREF_SKIP_TEXT_TOO_LARGE
    return None


def find_xrefs(text: bytes, strings: Sequence[ExtractedString],
               base: int = disasm.BASE_ADDRESS, workers: int = 1,
               window: int = disasm.WINDOW,
               max_bytes: Optional[int] = MAX_XREF_TEXT_BYTES,
               arch: str = "x64", delta: int = 0) -> Dict[int, Tuple[int, ...]]:
    """Map string address -> sorted code addresses that reference it (x86 and x64)."""
    if not strings or arch not in ("x86", "x64") or xref_skip_reason(len(text), max_bytes):
        return {}
    spans = sorted((s.address, s.address + s.length * (2 if s.encoding == "utf16le" else 1), s.address)
                   for s in strings)
    starts = [s.address for s in strings]
    hits: Dict[int, List[int]] = {}
    if workers and workers > 1 and len(text) > window:
        with ProcessPoolExecutor(max_workers=workers) as ex:
            for part in ex.map(_scan_window, _xref_windows(text, base, spans, window, arch, delta)):
                for key, sites in part.items():
                    bucket = hits.setdefault(key, [])
                    bucket.extend(sites)
    else:
        for part in _xref_windows(text, base, spans, window, arch, delta):
            for key, sites in _scan_window(part).items():
                bucket = hits.setdefault(key, [])
                bucket.extend(sites)
    del starts
    return {k: tuple(sorted(set(v))) for k, v in hits.items()}

def extract_with_xrefs(data: bytes, min_length: int = MIN_LENGTH, workers: int = 1,
                       max_bytes: Optional[int] = MAX_XREF_TEXT_BYTES) -> List[ExtractedString]:
    strings = extract(data, min_length)
    if loader.code_section(data) is None:
        return strings
    xrefs = find_xrefs(loader.text_bytes(data), strings, workers=workers, max_bytes=max_bytes,
                       arch=loader.arch(data) or "", delta=loader.va_delta(data))
    if not xrefs:
        return strings
    return [replace(s, xrefs=xrefs.get(s.address, ()))
            for s in strings]


LITERAL_SECTIONS = ("__cstring", "__ustring", "__oslogstring", "__objc_methname",
                    "__objc_classname")


def is_literal_section(name: str) -> bool:
    """Sections the compiler reserves for string literals (others hold accidental runs too)."""
    return name.split(",")[-1] in LITERAL_SECTIONS or name.startswith(".rodata")


def limit_items(items: List["ExtractedString"], cap: int) -> List["ExtractedString"]:
    """Cut to cap, giving up strings outside literal sections first; order is kept."""
    if len(items) <= cap:
        return items
    ranked = sorted(range(len(items)), key=lambda i: (not is_literal_section(items[i].section), i))
    return [items[i] for i in sorted(ranked[:cap])]


def extract_from_image(image, data: bytes, min_length: int = MIN_LENGTH) -> List["ExtractedString"]:
    """Scan every non-executable section of a format-independent image (M8).

    Addresses come from `BinaryImage` (already normalised to the 0x1000 space),
    so strings from Mach-O __cstring and ELF .rodata line up with disassembly.
    """
    result: List[ExtractedString] = []
    for sec in sorted(image.sections, key=lambda s: not is_literal_section(s.name)):
        if sec.executable or not sec.raw_size:
            continue
        blob = data[sec.raw_ptr:sec.raw_ptr + sec.raw_size]
        if not blob:
            continue
        used: List[Tuple[int, int]] = []
        for addr, value in scan_ascii(blob, sec.va, min_length):
            result.append(ExtractedString(addr, value, "ascii", sec.name, len(value),
                                          file_offset=sec.raw_ptr + (addr - sec.va)))
            used.append((addr, addr + len(value)))
        for addr, value in scan_utf16le(blob, sec.va, min_length):
            span = (addr, addr + len(value) * 2)
            if any(span[0] < u[1] and u[0] < span[1] for u in used):
                continue
            result.append(ExtractedString(addr, value, "utf16le", sec.name, len(value),
                                          file_offset=sec.raw_ptr + (addr - sec.va)))
        if len(result) >= MAX_STRINGS:
            break
    result.sort(key=lambda s: (s.address, s.encoding))
    return result
