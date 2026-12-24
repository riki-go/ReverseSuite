"""Windows PE coverage: x86, ARM64, packed, .NET and start tables, on built images."""
import contextlib
import io
import json
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from reversesuite import api, callgraph, cli, disasm, functions, loader, pe_code, strings

BASE32 = 0x400000
RX, RO = 0x60000020, 0x40000040


def build(sections, machine=0x14C, entry=0x1000, dirs=None, base=BASE32):
    """Smallest PE the loader accepts. sections: (name, rva, bytes, characteristics)."""
    wide = machine in (0x8664, 0xAA64)
    opt = bytearray(240 if wide else 224)
    struct.pack_into("<H", opt, 0, 0x20B if wide else 0x10B)
    struct.pack_into("<I", opt, 16, entry)
    struct.pack_into("<Q" if wide else "<I", opt, 24 if wide else 28, base)
    struct.pack_into("<I", opt, 108 if wide else 92, 16)
    for index, (rva, size) in (dirs or {}).items():
        struct.pack_into("<II", opt, (112 if wide else 96) + index * 8, rva, size)
    head = bytearray(b"MZ".ljust(0x3C, b"\0") + struct.pack("<I", 0x40) + b"PE\0\0")
    head += struct.pack("<HHIIIHH", machine, len(sections), 0, 0, 0, len(opt), 2) + opt
    pointer, table, body = 0x400, b"", b""
    for name, rva, raw, flags in sections:
        raw = raw.ljust((len(raw) + 0x1FF) & ~0x1FF, b"\0")
        table += name.encode().ljust(8, b"\0") + struct.pack(
            "<IIIIIIHHI", len(raw), rva, len(raw), pointer, 0, 0, 0, 0, flags)
        body += raw
        pointer += len(raw)
    return bytes((head + table).ljust(0x400, b"\0") + body)


def relocs(*rvas):
    page = rvas[0] & ~0xFFF
    items = b"".join(struct.pack("<H", 0x3000 | rva - page) for rva in rvas)
    return struct.pack("<II", page, 8 + len(items)) + items


def imports_blob(rva, name=b"Sleep", dll=b"KERNEL32.dll"):
    """Descriptor, terminator, lookup table (+40), IAT (+48), hint/name (+56), DLL name (+72)."""
    out = struct.pack("<IIIII", rva + 40, 0, 0, rva + 72, rva + 48) + b"\0" * 20
    out += struct.pack("<II", rva + 56, 0) * 2 + (b"\0\0" + name).ljust(16, b"\0") + dll + b"\0"
    return out


def x86_sample():
    text = bytearray(b"\xcc" * 0x200)

    def put(at, code):
        text[at:at + len(code)] = code

    va = BASE32 + 0x1000
    put(0x00, b"\x55\x8b\xec"                                   # entry: push ebp; mov ebp, esp
              + b"\x68" + struct.pack("<I", BASE32 + 0x2100)      # push offset "hello world"
              + b"\x68" + struct.pack("<I", va + 0x100)           # push offset L"merged"
              + b"\xe8" + struct.pack("<i", 0x40 - 0x12)          # call 0x1040
              + b"\xff\x15" + struct.pack("<I", BASE32 + 0x3030)  # call [Sleep]
              + b"\xff\x15" + struct.pack("<I", BASE32 + 0x2140)  # call [callback]
              + b"\x5d\xc3")
    put(0x30, b"\xff\xff\xff\xff\x06\x07")                      # table bytes that do not decode
    put(0x40, b"\x8b\xff\x55\x8b\xec\x5d\xc3")                  # hot-patchable prologue
    put(0x60, b"\x33\xc0\xc3")                                  # reached only through a pointer
    put(0x100, "merged".encode("utf-16le") + b"\0\0")
    put(0x120, b"SVWj\x00\xc3")                                 # code that reads as text
    rdata = bytearray(0x200)
    rdata[0x100:0x10C] = b"hello world\0"
    struct.pack_into("<II", rdata, 0x140, va + 0x60, va + 0x120)
    reloc = relocs(0x1004, 0x1009) + relocs(0x2140, 0x2144)
    return build([(".text", 0x1000, bytes(text), RX), (".rdata", 0x2000, bytes(rdata), RO),
                  (".idata", 0x3000, imports_blob(0x3000), RO), (".reloc", 0x4000, reloc, RO)],
                 dirs={1: (0x3000, 40), 5: (0x4000, len(reloc))})


class X86Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = x86_sample()
        cls.doc = api.analyze_bytes(cls.data)

    def values(self, kind):
        return {f["value"]: f for f in self.doc["findings"] if f["kind"] == kind}

    def test_functions(self):
        found = {f.start: f.sources for f in pe_code.survey(self.data).functions}
        self.assertEqual(sorted(found), [0x1000, 0x1040, 0x1060, 0x1120])
        self.assertIn("pointer", found[0x1060])

    def test_calls_use_image_addresses(self):
        edges = [(e["caller"], e["callee"], e["name"]) for e in self.doc["graph"]["edges"]]
        self.assertIn((0x1000, 0x1040, None), edges)
        self.assertIn((0x1000, None, "KERNEL32.dll!Sleep"), edges)
        self.assertEqual(self.doc["graph"]["indirect_calls"], 1)

    def test_strings_and_references(self):
        found = self.values("string")
        self.assertIn(0x1003, [e["offset"] for e in found["hello world"]["evidence"]])
        self.assertIn("merged", found)
        self.assertNotIn("SVWj", found)

    def test_guard_table_function_is_never_a_string(self):
        with mock.patch.object(pe_code, "guard_targets", return_value=[0x1100]):
            self.assertNotIn("merged", [s.value for s in strings.extract(self.data)])
            self.assertIn(0x1100, [f.start for f in pe_code.survey(self.data).functions])

    def test_valueflow_limit_is_reported(self):
        codes = [d["code"] for d in api.analyze_bytes(self.data, valueflow=True)["diagnostics"]]
        self.assertIn("pe.valueflow.unsupported_arch", codes)

    def test_disassembly_is_32_bit_and_complete(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, out = Path(tmp) / "x.exe", Path(tmp) / "x.jsonl"
            source.write_bytes(self.data)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(["disasm", str(source), "--out", str(out)]), 0)
            lines = [json.loads(line) for line in out.read_text().splitlines()]
        self.assertEqual((lines[0]["m"], lines[0]["o"]), ("push", "ebp"))
        self.assertIn(0x1040, [line["a"] for line in lines])


class X64Tests(unittest.TestCase):
    def test_exception_table_guard_table_and_delay_imports(self):
        base = 0x140000000
        text = bytearray(b"\xcc" * 0x200)
        text[0x00:0x07] = b"\xff\x15" + struct.pack("<i", 0x3030 - 0x1006) + b"\xc3"
        text[0x20:0x26] = b"\x90\x55\x50\x90\x90\xc3"  # a push pair inside a known function
        text[0x40:0x43] = b"\x31\xc0\xc3"
        text[0x60:0x63] = b"\x31\xc9\xc3"
        rdata = bytearray(0x200)
        rdata[0x00], rdata[0x10] = 0x01, 0x21  # unwind info: plain, chained
        struct.pack_into("<I", rdata, 0x20, 148)
        struct.pack_into("<QQI", rdata, 0x20 + 128, base + 0x20E0, 1, 1 << 28)
        struct.pack_into("<IB", rdata, 0xE0, 0x1060, 0)
        pdata = struct.pack("<9I", 0x1000, 0x1007, 0x2000, 0x1020, 0x1026, 0x2000, 0x1040, 0x1043, 0x2010)
        delay = struct.pack("<8I", 1, 0x3048, 0, 0x3030, 0x3040, 0, 0, 0) + b"\0" * 32
        delay = bytearray(delay.ljust(0x80, b"\0"))
        struct.pack_into("<Q", delay, 0x40, 0x3060)
        # The lookup terminator overlaps nothing: names start after it.
        delay[0x48:0x50] = b"\0" * 8
        struct.pack_into("<I", delay, 4, 0x3070)
        delay[0x60:0x68], delay[0x70:0x76] = b"\0\0Later\0", b"D.dll\0"
        data = build([(".text", 0x1000, bytes(text), RX), (".rdata", 0x2000, bytes(rdata), RO),
                      (".didat", 0x3000, bytes(delay), RO), (".pdata", 0x4000, pdata, RO)],
                     machine=0x8664, base=base,
                     dirs={3: (0x4000, len(pdata)), 10: (0x2020, 148), 13: (0x3000, 64)})
        found = {f.start: f.sources for f in pe_code.survey(data).functions}
        self.assertEqual(sorted(found), [0x1000, 0x1020, 0x1060])
        self.assertIn("unwind", found[0x1020])
        self.assertIn("pointer", found[0x1060])
        self.assertIn("D.dll!Later", [e.name for e in callgraph.build(data).edges])

    def test_small_constants_are_not_string_references(self):
        # mov ecx, 0x2000 is a number, not the string at normalised address 0x2000.
        text = b"\xb9\x00\x20\x00\x00\xc3"
        data = build([(".text", 0x1000, text, RX), (".rdata", 0x2000, b"constant\0", RO)],
                     machine=0x8664, base=0x140000000)
        item = [s for s in strings.extract_with_xrefs(data) if s.value == "constant"][0]
        self.assertEqual(item.xrefs, ())


class HonestGapTests(unittest.TestCase):
    def codes(self, doc):
        return [d["code"] for d in doc["diagnostics"]]

    def test_packed_file_is_degraded_not_a_crash(self):
        data = Path("fixtures/frozen/b_packed.exe").read_bytes()
        doc = api.analyze_bytes(data)
        self.assertEqual(doc["status"], "degraded")
        self.assertIn("pe.packed", self.codes(doc))
        self.assertEqual([f for f in doc["findings"] if f["kind"] == "function"], [])

    def test_dotnet_il_is_not_decoded_as_x86(self):
        clr = struct.pack("<IHHIII", 72, 2, 5, 0, 0, 1).ljust(72, b"\0")
        data = build([(".text", 0x1000, b"\x55\x8b\xec\xc3", RX), (".rdata", 0x2000, clr, RO)],
                     dirs={14: (0x2000, 72)})
        doc = api.analyze_bytes(data)
        self.assertIn("pe.dotnet.il", self.codes(doc))
        self.assertEqual(doc["graph"]["nodes"], [])

    def test_file_without_code_still_lists_strings(self):
        doc = api.analyze_bytes(build([(".rsrc", 0x1000, b"resource text\0", RO)], entry=0))
        self.assertIn("pe.code.missing", self.codes(doc))
        self.assertIn("resource text", [f["value"] for f in doc["findings"]])

    def test_code_section_with_another_name(self):
        data = build([("CODE", 0x1000, b"\x55\x8b\xec\x5d\xc3", RX)])
        self.assertEqual([f.start for f in pe_code.survey(data).functions], [0x1000])

    def test_arm64_uses_the_exception_table_and_reports_missing_calls(self):
        text = struct.pack("<8I", 0xD503201F, 0xD65F03C0, 0xD503201F, 0xD65F03C0,
                           0xD503201F, 0xD65F03C0, 0, 0)
        pdata = struct.pack("<6I", 0x1000, 2 << 2 | 1, 0x1008, 0x2000, 0x1010, 2 << 2 | 2)
        data = build([(".text", 0x1000, text, RX), (".xdata", 0x2000, struct.pack("<I", 2), RO),
                      (".pdata", 0x3000, pdata, RO)], machine=0xAA64, dirs={3: (0x3000, 24)})
        self.assertEqual([(f.start, f.size) for f in pe_code.survey(data).functions],
                         [(0x1000, 8), (0x1008, 8)])
        self.assertIn("pe.graph.unsupported_arch", self.codes(api.analyze_bytes(data)))

    def test_damaged_tables_do_not_raise(self):
        data = x86_sample()
        for index in (0, 1, 3, 5, 10, 13, 14):
            for rva, size in ((0xFFFFFFF0, 0x1000), (0x20FC, 0xFFFFFFFF), (0x1001, 7)):
                broken = bytearray(data)
                struct.pack_into("<II", broken, 0x40 + 24 + 96 + index * 8, rva, size)
                with self.subTest(index=index, rva=rva):
                    self.assertIn(api.analyze_bytes(bytes(broken))["status"], ("ok", "degraded"))


class SweepTests(unittest.TestCase):
    def test_parallel_windows_follow_the_architecture(self):
        blob = b"\x55\x8b\xec\xc3"
        self.assertIn(b"ebp", disasm._window_lines((blob, 0x1000, False, "x86")))

    def test_bytes_after_bad_data_are_kept(self):
        blob = b"\xc3\x06\x07\xc3"  # 06/07 are invalid on x64
        self.assertEqual([i.address for i in disasm.iter_instructions(blob)], [0x1000, 0x1003])
        self.assertEqual(len(list(disasm.iter_instructions(blob, data=True))), 4)

    def test_fragments_start_nothing(self):
        fn = functions.Function(0x1040, 8, ("prologue",), 900, "L4")
        self.assertEqual(functions.refine([fn], [(0x1000, 0x10)], 0x1100, [(0x1040, 0x20)])[-1].start, 0x1000)


if __name__ == "__main__":
    unittest.main()
