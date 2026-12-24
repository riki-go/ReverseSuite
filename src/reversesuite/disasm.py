"""Streaming disassembly to JSONL (optionally gzip), bounded memory.

Design notes (M1b):
- never materialise the whole instruction list
- capstone is called per 2 MB window (capstone 5.0.9 raises CS_ERR_MEM on larger buffers)
- the last instruction of a window that crosses the boundary is dropped to avoid misalignment
- output is deterministic: same input -> same bytes
"""
from __future__ import annotations

import gzip
from concurrent.futures import ProcessPoolExecutor
import json
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Optional, TextIO

import capstone

WINDOW = 2 * 1024 * 1024
BASE_ADDRESS = 0x1000


ARCH_ALIASES = {"x86_64": "x64", "amd64": "x64", "i386": "x86", "aarch64": "arm64"}


def engine_kwargs(arch: str = "x64") -> tuple:
    """(capstone arch, mode) for a logical architecture name (M8)."""
    arch = ARCH_ALIASES.get(arch, arch)
    if arch == "x64":
        return (capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    if arch == "x86":
        return (capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    if arch == "arm64":
        return (capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    if arch == "arm":
        return (capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM | capstone.CS_MODE_LITTLE_ENDIAN)
    if arch == "thumb":
        return (capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB | capstone.CS_MODE_LITTLE_ENDIAN)
    raise ValueError(f"unsupported architecture: {arch}")


def make_engine(arch: str = "x64", detail: bool = False) -> capstone.Cs:
    cs_arch, cs_mode = engine_kwargs(arch)
    md = capstone.Cs(cs_arch, cs_mode)
    md.detail = detail
    return md


@contextmanager
def resync(engine: capstone.Cs):
    """Continue after bytes that do not decode.

    Code sections embed jump tables and literal pools; without skipdata capstone
    stops at the first bad byte and the rest of the window is lost silently.
    """
    engine.skipdata = True
    try:
        yield engine
    finally:
        engine.skipdata = False


def iter_instructions(blob: bytes, base: int = BASE_ADDRESS, md: Optional[capstone.Cs] = None,
                      data: bool = False, window: int = WINDOW) -> Iterator[capstone.CsInsn]:
    """Linear sweep. data=True also yields undecodable bytes as `.byte` items (id 0)."""
    engine = md or make_engine()
    with resync(engine):
        for start in range(0, len(blob), window):
            piece = blob[start:start + window]
            pbase = base + start
            pend = pbase + len(piece)
            for insn in engine.disasm(piece, pbase):
                if insn.address + insn.size > pend:
                    break
                if insn.id or data:
                    yield insn


def format_line(insn: capstone.CsInsn, slim: bool = False) -> bytes:
    if slim:
        return ('{"a":%d,"m":"%s"}\n' % (insn.address, insn.mnemonic)).encode("utf-8")
    return ('{"a":%d,"m":"%s","o":"%s"}\n' % (insn.address, insn.mnemonic, insn.op_str)).encode("utf-8")


@contextmanager
def open_writer(path: Path, use_gzip: bool = False):
    path.parent.mkdir(parents=True, exist_ok=True)
    if use_gzip:
        handle = gzip.open(path, "wb", compresslevel=6)
    else:
        handle = open(path, "wb", buffering=1024 * 1024)
    try:
        yield handle
    finally:
        handle.close()


def _window_lines(payload):
    """Worker: decode one fixed window and return serialized JSONL bytes."""
    blob, base, slim = payload[:3]
    if len(payload) > 3:
        arch = payload[3]
        engine = make_engine(arch)
    else:
        engine = make_engine()
    out = bytearray()
    end = base + len(blob)
    with resync(engine):
        for insn in engine.disasm(blob, base):
            if insn.address + insn.size > end:
                break
            out += format_line(insn, slim)
    return bytes(out)


def _windows(blob: bytes):
    for start in range(0, len(blob), WINDOW):
        yield blob[start:start + WINDOW], BASE_ADDRESS + start


def write_stream_parallel(blob: bytes, out_path: Path, use_gzip: bool = False, slim: bool = False,
                          workers: int = 2, arch: str = "x64") -> dict:
    tasks = [(piece, base, slim, arch) for piece, base in _windows(blob)]
    started = time.perf_counter()
    count = 0
    written = 0
    with ProcessPoolExecutor(max_workers=workers) as ex:
        chunks = ex.map(_window_lines, tasks)
        with open_writer(out_path, use_gzip) as fh:
            for chunk in chunks:
                fh.write(chunk)
                written += len(chunk)
                count += chunk.count(b"\n")
    wall = time.perf_counter() - started
    result = {
        "out": str(out_path),
        "gzip": use_gzip,
        "slim": slim,
        "workers": workers,
        "instructions": count,
        "jsonl_raw_bytes": written,
        "file_bytes": out_path.stat().st_size if out_path.exists() else 0,
        "wall_s": round(wall, 3),
        "instr_per_s": round(count / wall, 0) if wall else 0,
    }
    if use_gzip and written:
        result["gzip_over_raw_pct"] = round(100.0 * result["file_bytes"] / written, 2)
    return result

def write_stream(blob: bytes, out_path: Path, use_gzip: bool = False, slim: bool = False,
                 md: Optional[capstone.Cs] = None, workers: int = 1, arch: str = "x64") -> dict:
    if workers and workers > 1:
        return write_stream_parallel(blob, out_path, use_gzip, slim, workers, arch)
    engine = md or make_engine(arch)
    count = 0
    written = 0
    started = time.perf_counter()
    with open_writer(out_path, use_gzip) as fh:
        for insn in iter_instructions(blob, BASE_ADDRESS, engine, data=True):
            line = format_line(insn, slim)
            fh.write(line)
            written += len(line)
            count += 1
    wall = time.perf_counter() - started
    result = {
        "out": str(out_path),
        "gzip": use_gzip,
        "slim": slim,
        "instructions": count,
        "jsonl_raw_bytes": written,
        "file_bytes": out_path.stat().st_size if out_path.exists() else 0,
        "wall_s": round(wall, 3),
        "instr_per_s": round(count / wall, 0) if wall else 0,
    }
    if use_gzip and written:
        result["gzip_over_raw_pct"] = round(100.0 * result["file_bytes"] / written, 2)
    return result
