"""Function discovery: recursive descent with thunk collapsing (AC-15).

Pipeline:
1. seeds = exports + entry point + direct call targets
2. decode each seed until a terminator (ret / unconditional jmp / int3 / ud2)
3. collapse thunks (body <= 16 bytes starting with jmp) into their targets
4. drop seeds that fall inside an already accepted function
"""
from __future__ import annotations

import bisect
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Set

import capstone

from . import disasm, rules, schema

CONF_EXPORT = 1000
CONF_ENTRY = 950
CONF_CALL = 900

TERMINATORS = {"ret", "retf", "jmp", "int3", "ud2", "hlt"}
ARM_TERMINATORS = {"ret", "retaa", "retab", "br", "b", "udf", "brk"}
# 32-bit ARM has no `ret`: it returns by writing pc (see _ends).
ARM32_TERMINATORS = frozenset({"b", "b.w", "bx", "udf", "udf.w", "bkpt"})
ARCH_TERMINATORS = {"x86": TERMINATORS, "x64": TERMINATORS, "arm": ARM32_TERMINATORS,
                    "thumb": ARM32_TERMINATORS, "arm64": ARM_TERMINATORS}
BRANCH_MNEMONICS = {"x86": ("call",), "x64": ("call",), "arm": ("bl",), "thumb": ("bl",),
                    "arm64": ("bl",)}  # blx <imm> switches ARM/Thumb state, so its target is not followed
TAIL_MNEMONICS = {"x86": ("jmp",), "x64": ("jmp",), "arm": ("b",), "thumb": ("b", "b.w"),
                  "arm64": ("b",)}
MAX_INSNS_PER_FUNCTION = 20000
THUNK_MAX_BYTES = 16
PROLOGUE_LOOKBACK = 12
MAX_FUNCTION_TEXT_BYTES = 32 * 1024 * 1024
FUNCTION_SKIP_TEXT_TOO_LARGE = "text_too_large_for_functions"


@dataclass(frozen=True)
class Function:
    start: int
    size: int
    sources: tuple
    confidence_permille: int
    level: str

    def as_dict(self) -> dict:
        return {"start": self.start, "size": self.size, "sources": list(self.sources),
                "confidence_permille": self.confidence_permille, "level": self.level}


def skip_reason(text_bytes: int, max_bytes: Optional[int] = MAX_FUNCTION_TEXT_BYTES) -> Optional[str]:
    """Diagnostic code when discovery is skipped, else None."""
    if max_bytes is not None and text_bytes > max_bytes:
        return FUNCTION_SKIP_TEXT_TOO_LARGE
    return None


def _branch_target(op_str: str) -> Optional[int]:
    """Immediate branch target; capstone prints `0x..` on x86 and `#0x..` on ARM."""
    text = op_str[1:] if op_str.startswith("#") else op_str
    if not text.startswith("0x"):
        return None
    try:
        return int(text, 16)
    except ValueError:
        return None


def _ends(mnemonic: str, op_str: str, terminators) -> bool:
    if mnemonic in terminators:
        return True
    if terminators is ARM32_TERMINATORS:
        if mnemonic in ("pop", "pop.w", "ldm", "ldm.w"):
            return "pc" in op_str
        return mnemonic in ("ldr", "ldr.w", "mov") and op_str.startswith("pc,")
    return False


def _build_index(engine: capstone.Cs, blob: bytes, base: int):
    """address -> (size, mnemonic, op_str) for every decoded instruction."""
    index = {}
    for insn in disasm.iter_instructions(blob, base, engine):
        index[insn.address] = (insn.size, insn.mnemonic, insn.op_str)
    return index


def _scan_from(engine: capstone.Cs, blob: bytes, base: int, start: int, terminators=frozenset(TERMINATORS)):
    """Decode from an address that the linear index may have missed."""
    off = start - base
    if off < 0 or off >= len(blob):
        return [], False
    seq = []
    addr = start
    for insn in engine.disasm(blob[off:], addr):
        seq.append((insn.address, insn.size, insn.mnemonic, insn.op_str))
        if _ends(insn.mnemonic, insn.op_str, terminators):
            return seq, True
        if len(seq) >= MAX_INSNS_PER_FUNCTION:
            return seq, False
    return seq, bool(seq and _ends(seq[-1][2], seq[-1][3], terminators))

def _decode_body(index: dict, base: int, start: int, limit: int, terminators=frozenset(TERMINATORS)):
    """Walk the index from start until a terminator. Returns (end, terminated, count)."""
    addr = start
    count = 0
    while addr in index and count < MAX_INSNS_PER_FUNCTION:
        size, mnemonic, op_str = index[addr]
        addr += size
        count += 1
        if _ends(mnemonic, op_str, terminators):
            return (addr, True, count)
    return (addr, False, count)

RULE_FUNCTION = "pe.function.discover"


def to_findings(funcs: Iterable["Function"], rule: str = RULE_FUNCTION):
    """AC-14: convert discovered functions into schema findings."""
    out = []
    for fn in funcs:
        out.append(schema.Finding(
            kind="function",
            value=f"0x{fn.start:x}",
            confidence_permille=fn.confidence_permille,
            level=fn.level,
            rule=rule,
            evidence=[schema.Evidence(offset=fn.start, space="va", xref=None, rule=rule)],
        ))
    return out


def _prologue_at(index: dict, addr: int, size: int, mnemonic: str, op_str: str, arch: str) -> bool:
    """Architecture-specific function prologue heuristic."""
    compact = op_str.replace(" ", "")
    if arch == "x86":
        nxt = index.get(addr + size)
        return (mnemonic == "push" and compact == "ebp" and nxt is not None
                and nxt[1] == "mov" and nxt[2].replace(" ", "") == "ebp,esp")
    if arch == "x64":
        if mnemonic != "push" or compact != "rbp":
            return False
        nxt = index.get(addr + size)
        if nxt is None:
            return False
        _ns, nmn, nop = nxt
        flat = nop.replace(" ", "")
        return bool((nmn == "mov" and flat in ("rbp,rsp", "ebp,esp"))
                    or nmn == "push"
                    or (nmn == "sub" and flat.startswith("rsp,")))
    if arch == "arm64":
        # stp x29, x30, [sp, #-N]!  /  stp w29, w30, [sp, #-N]!
        return mnemonic == "stp" and compact.startswith(("x29,x30,[sp", "w29,w30,[sp"))
    if arch == "arm":
        return mnemonic == "push" and compact.startswith(("{r4", "{r7", "{fp", "{lr"))
    if arch == "thumb":
        return mnemonic in ("push", "push.w") and "lr" in compact
    return False


def _prologue_start(index: dict, addr: int, arch: str) -> int:
    """First instruction of the prologue whose frame-record save sits at addr.

    ARM64 often saves other registers first (`stp x20, x19, [sp, #-32]!` then
    `stp x29, x30, [sp, #16]`), so the frame save is not the function start.
    """
    if arch == "x86":
        # MSVC hot-patch point: `mov edi, edi` before `push ebp`.
        before = index.get(addr - 2)
        return addr - 2 if before is not None and before[1:] == ("mov", "edi, edi") else addr
    if arch != "arm64":
        return addr
    cursor = addr
    for _ in range(PROLOGUE_LOOKBACK + 1):
        item = index.get(cursor)
        if item is None or item[1] in ARM_TERMINATORS or item[1].startswith(("bl", "cb", "tb", "b.")):
            return addr
        compact = item[2].replace(" ", "")
        if (item[1] in ("stp", "str") and "[sp,#-" in compact and compact.endswith("]!")) or (
                item[1] == "sub" and compact.startswith("sp,sp,")):
            before = index.get(cursor - 4)
            if before is not None and before[1] in ("pacibsp", "paciasp", "bti"):
                cursor -= 4
            return cursor
        cursor -= 4
    return addr


def from_starts(starts: Iterable[int], base: int, limit: int, exports: Optional[List[int]] = None,
                entry: Optional[int] = None) -> List[Function]:
    """Functions from a linker-written start table; each one runs to the next start.

    The table lists every function, so no code is decoded and the text size cap
    does not apply. Sizes include alignment padding before the next function.
    """
    known = {addr for addr in starts if base <= addr < limit}
    if entry is not None and base <= entry < limit:
        known.add(entry)
    exported = set(exports or [])
    ordered = sorted(known)
    out: List[Function] = []
    for start, end in zip(ordered, ordered[1:] + [limit]):
        sources = ["function_starts"]
        if start == entry:
            sources.append("entry")
        if start in exported:
            sources.append("export")
        out.append(Function(start=start, size=end - start, sources=tuple(sorted(sources)),
                            confidence_permille=CONF_EXPORT, level="L0"))
    return out


GUESSED = {"prologue", "thunk", "thunk_target", "padding"}


def refine(found: Iterable[Function], unwind: Iterable[tuple], limit: int,
           fragments: Iterable[tuple] = ()) -> List[Function]:
    """Merge heuristic results with (start, size or None) entries from an unwind table.

    Table entries are added when discovery missed them. A start that rests on code
    shape alone is dropped when it lies inside a function whose extent the table
    gives. Code the table does not cover keeps the heuristic result. Fragments are
    (start, size) ranges that continue another function, so they start nothing.
    """
    sizes: Dict[int, Optional[int]] = {}
    for start, size in unwind:
        if start < limit and sizes.get(start) is None:
            sizes[start] = size
    spans = sorted([(start, start + size) for start, size in sizes.items() if size]
                   + [(start - 1, start + size) for start, size in fragments if size])
    lows = [start for start, _end in spans]

    def inside(addr: int) -> bool:
        at = bisect.bisect_left(lows, addr) - 1
        return at >= 0 and addr < spans[at][1]

    kept = {fn.start: fn for fn in found
            if fn.start in sizes or not set(fn.sources) <= GUESSED or not inside(fn.start)}
    ordered = sorted(set(kept) | set(sizes))
    out: List[Function] = []
    for start, following in zip(ordered, ordered[1:] + [limit]):
        fn = kept.get(start)
        if start not in sizes:
            out.append(fn)
            continue
        size = sizes[start] or (fn.size if fn else following - start)
        out.append(Function(start=start, size=min(size, following - start),
                            sources=tuple(sorted(set(fn.sources if fn else ()) | {"unwind"})),
                            confidence_permille=max(CONF_ENTRY, fn.confidence_permille if fn else 0),
                            level="L0"))
    return out


def discover(blob: bytes, base: int = disasm.BASE_ADDRESS,
             exports: Optional[List[int]] = None,
             entry: Optional[int] = None,
             md: Optional[capstone.Cs] = None,
             max_bytes: Optional[int] = MAX_FUNCTION_TEXT_BYTES,
             arch: str = "x64",
             pointers: Optional[Iterable[int]] = None) -> List[Function]:
    if skip_reason(len(blob), max_bytes):
        return []
    arch = disasm.ARCH_ALIASES.get(arch, arch)
    terminators = ARCH_TERMINATORS.get(arch, TERMINATORS)
    branches = BRANCH_MNEMONICS.get(arch, ("call",))
    tails = TAIL_MNEMONICS.get(arch, ("jmp",))
    engine = md or disasm.make_engine(arch)
    index = _build_index(engine, blob, base)
    limit = base + len(blob)

    seeds: Dict[int, Set[str]] = {}
    for addr in exports or []:
        seeds.setdefault(addr, set()).add("export")
    if entry is not None and base <= entry < limit:
        seeds.setdefault(entry, set()).add("entry")
    for addr in pointers or ():  # address-taken functions named by a table in the file
        seeds.setdefault(addr, set()).add("pointer")

    previous_mnemonic = ""
    for addr, (size, mnemonic, op_str) in index.items():
        # Linkers fill the gap before the next function with int3.
        if previous_mnemonic == "int3" and mnemonic != "int3" and addr % 16 == 0:
            seeds.setdefault(addr, set()).add("padding")
        previous_mnemonic = mnemonic
        if mnemonic in branches:
            target = _branch_target(op_str)
            if target is not None and base <= target < limit:
                seeds.setdefault(target, set()).add("call_target")
        elif _prologue_at(index, addr, size, mnemonic, op_str, arch):
            seeds.setdefault(_prologue_start(index, addr, arch), set()).add("prologue")

    bodies: Dict[int, tuple] = {}
    for start in sorted(seeds):
        if start in index:
            end, terminated, count = _decode_body(index, base, start, limit, terminators)
        else:
            seq, terminated = _scan_from(engine, blob, base, start, terminators)
            count = len(seq)
            for item in seq:
                index.setdefault(item[0], (item[1], item[2], item[3]))
            end = seq[-1][0] + seq[-1][1] if seq else start
        if not terminated:
            continue
        first = index.get(start)
        if first is not None and first[1] in tails and (end - start) <= THUNK_MAX_BYTES:
            target = _branch_target(first[2])
            if target is not None and base <= target < limit:
                seeds.setdefault(start, set()).add("thunk")
                seeds.setdefault(target, set()).add("thunk_target")
        bodies[start] = (end, terminated, count)

    STRONG = {"export", "entry", "prologue", "thunk", "pointer", "padding"}
    accepted: Dict[int, tuple] = {}
    previous = None
    for start in sorted(bodies):
        end, terminated, count = bodies[start]
        if previous is not None and start < accepted[previous][0]:
            if seeds.get(start, set()) & STRONG:
                prev_end, prev_term, prev_count = accepted[previous]
                accepted[previous] = (start, prev_term, prev_count)
            else:
                continue
        accepted[start] = (end, terminated, count)
        previous = start

    # Gap pass: unclaimed short jmp blocks that target an accepted function.
    spans = sorted((start, end) for start, (end, _t, _c) in accepted.items())

    def covered(addr: int) -> bool:  # accepted bodies never overlap
        at = bisect.bisect_right(spans, (addr, float("inf"))) - 1
        return at >= 0 and addr < spans[at][1]

    for addr, (size, mnemonic, op_str) in sorted(index.items()):
        if mnemonic != "jmp" or not op_str.startswith("0x") or size > THUNK_MAX_BYTES:
            continue
        if addr in accepted or covered(addr):
            continue
        try:
            target = int(op_str, 16)
        except ValueError:
            continue
        if target in accepted:
            accepted[addr] = (addr + size, True, 1)
            seeds.setdefault(addr, set()).add("thunk")
            bisect.insort(spans, (addr, addr + size))

    functions: List[Function] = []
    for start in sorted(accepted):
        end, terminated, count = accepted[start]
        srcs = sorted(seeds.get(start, set()))
        if "export" in srcs:
            conf, level = CONF_EXPORT, "L0"
        elif "entry" in srcs:
            conf, level = CONF_ENTRY, "L0"
        elif "pointer" in srcs:
            conf, level = CONF_ENTRY, "L1"
        else:
            conf, level = CONF_CALL, "L4"
        functions.append(Function(start=start, size=max(0, end - start),
                                   sources=tuple(srcs), confidence_permille=conf, level=level))
    return functions

def entry_point(data: bytes) -> Optional[int]:
    """Entry point mapped into the disassembly address space (or None if outside the code section)."""
    import struct
    from . import loader
    e = struct.unpack_from("<I", data, 0x3C)[0]
    ep_rva = struct.unpack_from("<I", data, e + 24 + 16)[0]
    code = loader.code_section(data)
    if code is None or not ep_rva:
        return None
    if code.virtual_address <= ep_rva < code.virtual_address + max(code.virtual_size, code.raw_size):
        return disasm.BASE_ADDRESS + (ep_rva - code.virtual_address)
    return None
