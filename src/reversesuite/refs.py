"""Where Android and ARM64 code uses a string or calls an imported function."""
from __future__ import annotations

import bisect
import re
import struct
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .formats import dexgraph
from .strings import ExtractedString, is_literal_section

# const-string, const-string/jumbo and the invoke family that carries a method index.
DEX_STRING_OPS = {0x1A, 0x1B}
DEX_CALL_OPS = {op for op, kind in dexgraph.INVOKE_KINDS.items() if kind != "custom"}
DEX_OPERANDS = re.compile(rb"(?=([\x1a\x1b\x6e-\x72\x74-\x78\xfa\xfb])[\s\S]([\s\S]{2}))")
LOOKAHEAD = 24  # instructions followed after an ADRP
SWIFT_BIAS = 32  # Swift points this far in front of a literal


def dex_users(data: bytes, code_offsets: Dict[int, int], string_ids: Set[int],
              method_ids: Set[int]) -> Tuple[Dict[int, List[int]], Dict[int, List[int]]]:
    """string index -> methods that load it, and method index -> methods that call it."""
    loads: Dict[int, Set[int]] = {}
    calls: Dict[int, Set[int]] = {}
    ordered = sorted((offset, method) for method, offset in code_offsets.items())
    starts = [offset for offset, _method in ordered]
    # A byte search finds the few methods worth decoding; decoding settles what is real.
    candidates: Set[int] = set()
    low = {value & 0xFFFF for value in string_ids}
    for found in DEX_OPERANDS.finditer(data):
        index = found.group(2)[0] | found.group(2)[1] << 8
        if index in (low if found.group(1)[0] in DEX_STRING_OPS else method_ids):
            at = bisect.bisect_right(starts, found.start()) - 1
            if at >= 0:
                candidates.add(starts[at])
    for offset, method in ordered:
        if offset not in candidates:
            continue
        code = dexgraph._code_insns(data, offset)
        if code is None:
            continue
        units = struct.unpack("<%dH" % (len(code) // 2), code)
        for pc, opcode in dexgraph.walk(units):
            if opcode in DEX_STRING_OPS and pc + opcode - 0x19 < len(units):
                index = units[pc + 1] | (units[pc + 2] << 16 if opcode == 0x1B else 0)
                if index in string_ids:
                    loads.setdefault(index, set()).add(method)
            elif opcode in DEX_CALL_OPS and pc + 1 < len(units) and units[pc + 1] in method_ids:
                calls.setdefault(units[pc + 1], set()).add(method)
    return ({key: sorted(value) for key, value in loads.items()},
            {key: sorted(value) for key, value in calls.items()})


def _signed(value: int, bits: int) -> int:
    return value - (1 << bits) if value >> (bits - 1) else value


def _writes(word: int, register: int) -> bool:
    """Whether an instruction (probably) replaces the register's value."""
    group = word >> 25 & 0xF
    if group in (0xA, 0xB):  # branches; a call may change x0-x18
        return word >> 26 == 0x25 and register <= 18
    if word & 0x1F != register or word >> 26 & 1:  # bit 26: the target is a SIMD register
        return False
    if group & 0x5 == 0x4:  # loads write their target, stores do not
        return word >> 22 & 3 != 0
    return True


def arm64_targets(code: bytes, base: int, shift: int, pages: Set[int],
                  emit: Callable[[int, int], None]) -> None:
    """emit(site, address) for each PC-relative address whose real 4 KB page is in pages.

    shift is real address - normalised address; ADRP works on real pages.
    """
    count = len(code) // 4
    word_at = struct.Struct("<I").unpack_from
    for found in re.finditer(rb"[\x10\x30\x50\x70\x90\xb0\xd0\xf0\x58]", code):
        at = found.start() - 3
        if at < 0 or at & 3:
            continue
        word = word_at(code, at)[0]
        site = base + at
        here = site + shift
        if word >> 24 == 0x58:  # ldr x, literal
            target = here + _signed(word >> 5 & 0x7FFFF, 19) * 4
            if target >> 12 in pages:
                emit(site, target - shift)
            continue
        delta = _signed((word >> 5 & 0x7FFFF) << 2 | word >> 29 & 3, 21)
        register = word & 0x1F
        if not word >> 31:  # adr
            if here + delta >> 12 in pages:
                emit(site, here + delta - shift)
            continue
        page = (here >> 12) + delta
        if page not in pages:
            continue
        for step in range(1, LOOKAHEAD):
            if at // 4 + step >= count:
                break
            following = word_at(code, at + step * 4)[0]
            if following >> 5 & 0x1F == register:
                immediate = following >> 10 & 0xFFF
                if following & 0xFFC00000 == 0x91000000:  # add x, x, #imm
                    emit(site + step * 4, (page << 12) + immediate - shift)
                elif following & 0xFFC00000 == 0xF9400000:  # ldr x, [x, #imm]
                    emit(site + step * 4, (page << 12) + immediate * 8 - shift)
            if following & 0xFC000000 == 0x14000000 or following & 0xFFFFFC1F in (0xD65F0000, 0xD61F0000):
                break  # b, ret, br: what follows runs in another context
            if _writes(following, register):
                break


def arm64_calls(code: bytes, base: int, targets: Dict[int, str]) -> Dict[str, List[int]]:
    """name -> sites of `bl` and `b` instructions that go to one of the targets."""
    out: Dict[str, List[int]] = {}
    unpack = struct.Struct("<I").unpack_from
    for found in re.finditer(rb"[\x14-\x17\x94-\x97]", code):
        at = found.start() - 3
        if at < 0 or at & 3:
            continue
        name = targets.get(base + at + _signed(unpack(code, at)[0] & 0x3FFFFFF, 26) * 4)
        if name is not None:
            out.setdefault(name, []).append(base + at)
    return out


def _pointers(image, data: bytes, known: Set[int]) -> Dict[int, int]:
    """Objective-C slot address -> string address: @"..." objects and selector references."""
    out: Dict[int, int] = {}
    for sec in image.sections:
        name = sec.name.split(",")[-1]
        stride, field = {"__cfstring": (32, 16), "__objc_selrefs": (8, 0)}.get(name, (0, 0))
        for at in range(0, sec.raw_size - stride + 1, stride) if stride else ():
            raw = struct.unpack_from("<Q", data, sec.raw_ptr + at + field)[0]
            # Chained fixups keep the target in the low bits, as an address or an image offset.
            for value in (raw, raw & 0xFFFFFFFFF, (raw & 0xFFFFFFFFF) + image.image_base,
                          (raw & 0xFFFFFFFF) + image.image_base):
                if value - image.shift in known:
                    out[sec.va + at] = value - image.shift
                    break
    return out


def arm64_string_users(image, data: bytes, items: Sequence[ExtractedString],
                       wanted: Set[int]) -> Dict[int, Tuple[int, ...]]:
    """string address -> code addresses that load it. items are all strings of the image."""
    starts = sorted({item.address for item in items})
    known = set(starts)
    literal = sorted((item.address, item.address + item.length * (2 if item.encoding == "utf16le" else 1))
                     for item in items if is_literal_section(item.section))
    lows = [low for low, _high in literal]
    slots = {slot: target for slot, target in _pointers(image, data, known).items() if target in wanted}
    swift = image.format == "macho"

    def resolve(address: int) -> Optional[int]:
        if address in slots:
            return slots[address]
        if address in known:
            return address
        if swift and address + SWIFT_BIAS in known:
            return address + SWIFT_BIAS
        at = bisect.bisect_right(lows, address) - 1
        return lows[at] if at >= 0 and address < literal[at][1] else None

    pages: Set[int] = set()
    for item in items:
        if item.address in wanted:
            low = item.address + image.shift - (SWIFT_BIAS if swift else 0)
            pages.update(range(low >> 12, (item.address + image.shift + item.length * 2 >> 12) + 1))
    pages.update(slot + image.shift >> 12 for slot in slots)
    out: Dict[int, Set[int]] = {}

    def emit(site: int, address: int) -> None:
        target = resolve(address)
        if target in wanted:
            out.setdefault(target, set()).add(site)

    arm64_targets(image.code, image.code_va, image.shift, pages, emit)
    # Newer compilers send Objective-C messages through one stub per selector.
    stubs: Dict[int, int] = {}
    for sec in image.sections:
        if sec.name.endswith("__objc_stubs"):
            def stub(site: int, address: int, sec=sec) -> None:
                if address in slots:
                    stubs[sec.va + (site - sec.va) // 32 * 32] = slots[address]
            arm64_targets(data[sec.raw_ptr:sec.raw_ptr + sec.raw_size], sec.va, image.shift, pages, stub)
    if stubs:
        for target, sites in arm64_calls(image.code, image.code_va, stubs).items():
            out.setdefault(target, set()).update(sites)
    return {target: tuple(sorted(sites)) for target, sites in out.items()}


def function_starts(image) -> List[int]:
    """Function starts the file itself declares; empty when it declares none."""
    known: Iterable[int] = image.function_starts or [start for start, _size in image.unwind_ranges]
    return sorted(set(known))


def owners(starts: Sequence[int], sites: Iterable[int]) -> Tuple[int, ...]:
    """Functions that contain the given code addresses."""
    found = (bisect.bisect_right(starts, site) - 1 for site in sites)
    return tuple(sorted({starts[at] for at in found if at >= 0}))
