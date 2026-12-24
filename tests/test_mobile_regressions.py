"""Android/iOS results that used to go missing without any diagnostic."""
from __future__ import annotations

import io
import pathlib
import plistlib
import struct
import sys
import unittest
import zipfile
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from reversesuite import analysis, api, functions, strings  # noqa: E402
from reversesuite.formats import SectionInfo, container, elf, load, macho  # noqa: E402

MOBILE = ROOT / "fixtures" / "mobile"
URL = "https://demo.test/login"


def fixture(name: str) -> bytes:
    return (MOBILE / name).read_bytes()


def values(result, kind: str) -> list:
    return [item.value for item in result.findings if item.kind == kind]


def starts(result) -> list:
    return sorted(int(value, 16) for value in values(result, "function"))


def fat(blob: bytes, offset: int = 0x4000) -> bytes:
    head = struct.pack(">II", 0xCAFEBABE, 1) + struct.pack(">IIIII", 0x0100000C, 0, offset, len(blob), 14)
    return head.ljust(offset, b"\0") + blob


def ipa(members: dict) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, payload in members.items():
            archive.writestr("Payload/Demo.app/" + name, payload)
    return buffer.getvalue()


class ElfTests(unittest.TestCase):
    def test_strings_before_text_are_reported_with_file_offsets(self):
        for name in ("libdemo64.so", "libdemo32.so"):
            with self.subTest(name=name):
                data = fixture(name)
                result = analysis.analyze_bytes(data, name)
                hits = [f for f in result.findings if f.kind == "string" and f.value == URL]
                self.assertEqual(len(hits), 1)
                evidence = hits[0].evidence[0]
                self.assertEqual(evidence.space, "file")
                self.assertEqual(data[evidence.offset:evidence.offset + len(URL)], URL.encode())

    def test_arm64_functions_and_imports(self):
        result = analysis.analyze_bytes(fixture("libdemo64.so"), "libdemo64.so")
        self.assertEqual(starts(result), [0x1000, 0x101C, 0x1050])
        self.assertEqual(load(fixture("libdemo64.so")).imports, ["puts"])

    def test_thumb_functions_match_symbols(self):
        data = fixture("libdemo32.so")
        image = load(data)
        self.assertTrue(image.metadata["thumb"])
        self.assertEqual({name for _a, name in image.symbols}, {"helper_a", "helper_b", "main"})
        result = analysis.analyze_bytes(data, "libdemo32.so")
        self.assertEqual(starts(result), sorted({addr for addr, _n in image.symbols}))

    def test_thumb_is_found_without_symbols(self):
        image = load(fixture("libdemo32.so"))
        self.assertTrue(elf._is_thumb(0, [], image.code))
        self.assertFalse(elf._is_thumb(0, [], struct.pack("<II", 0xE92D4800, 0xE8BD8800)))
        found = functions.discover(image.code, arch="thumb")
        self.assertEqual([fn.start for fn in found], sorted({addr for addr, _n in image.symbols}))


class UnwindTests(unittest.TestCase):
    @staticmethod
    def section(name, va, raw_ptr, size):
        return SectionInfo(0, name, va, size, raw_ptr, size)

    @staticmethod
    def function(start, size, *sources):
        return functions.Function(start, size, sources, 900, "L4")

    def test_exidx_entries(self):
        words = struct.pack("<IIII", (0x1000 - 0x5000) & 0x7FFFFFFF, 1, (0x1021 - 0x5008) & 0x7FFFFFFF, 1)
        self.assertEqual(elf._exidx_ranges(words, self.section(".ARM.exidx", 0x5000, 0, 16)),
                         [(0x1000, None), (0x1020, None)])

    def test_eh_frame_table_and_sizes(self):
        hdr_va, frame_va = 0x8000, 0x9000
        header = struct.pack("<BBBBiI", 1, 0x1B, 3, 0x3B, 0, 2)
        header += struct.pack("<iiii", 0x1000 - hdr_va, frame_va - hdr_va, 0x1040 - hdr_va, frame_va + 16 - hdr_va)
        frame = struct.pack("<IIiI", 12, 0, 0x1000 - (frame_va + 8), 0x30)
        frame += struct.pack("<IIiI", 12, 0, 0x7777, 0x30)  # start disagrees: size is not trusted
        data = header + frame
        hdr = self.section(".eh_frame_hdr", hdr_va, 0, len(header))
        eh = self.section(".eh_frame", frame_va, len(header), len(frame))
        self.assertEqual(elf._eh_frame_ranges(data, hdr, eh), [(0x1000, 0x30), (0x1040, None)])
        self.assertEqual(elf._eh_frame_ranges(data, hdr, None), [(0x1000, None), (0x1040, None)])
        short = self.section(".eh_frame_hdr", hdr_va, 0, 20)
        self.assertEqual(len(elf._eh_frame_ranges(data, short, eh)), 1)

    def test_refine_drops_only_guesses_inside_a_known_function(self):
        found = [self.function(0x1000, 0x10, "prologue"), self.function(0x1010, 0x10, "thunk"),
                 self.function(0x1020, 0x10, "call_target"), self.function(0x1080, 0x10, "prologue")]
        out = functions.refine(found, [(0x1000, 0x40), (0x1060, None)], 0x1100)
        self.assertEqual([(fn.start, fn.size) for fn in out],
                         [(0x1000, 0x20), (0x1020, 0x10), (0x1060, 0x20), (0x1080, 0x10)])
        self.assertEqual(out[0].sources, ("prologue", "unwind"))
        self.assertEqual(out[2].sources, ("unwind",))

    def test_large_text_is_reported(self):
        with mock.patch.object(functions, "skip_reason", return_value="text_too_large_for_functions"):
            result = analysis.analyze_bytes(fixture("libdemo64.so"), "libdemo64.so")
        self.assertIn("text_too_large_for_functions", [d.code for d in result.diagnostics])


class Arm64DiscoveryTests(unittest.TestCase):
    NOP, RET = 0xD503201F, 0xD65F03C0

    def discover(self, *words):
        return [fn.start for fn in functions.discover(struct.pack("<%dI" % len(words), *words), arch="arm64")]

    def test_call_target_without_a_prologue_is_found(self):
        # stp x29,x30,[sp,#-16]! ; bl +12 ; ldp ; ret ; <leaf> nop ; ret
        self.assertEqual(self.discover(0xA9BF7BFD, 0x94000003, 0xA8C17BFD, self.RET, self.NOP, self.RET),
                         [0x1000, 0x1010])

    def test_undecodable_word_does_not_end_the_sweep(self):
        self.assertEqual(self.discover(0xA9BF7BFD, self.RET, 0xFFFFFFFF, 0xA9BF7BFD, self.RET), [0x1000, 0x100C])


class IosTests(unittest.TestCase):
    def test_multi_register_prologue_is_one_function(self):
        image = load(fixture("Demo"))
        found = functions.discover(image.code, exports=[], entry=image.entry, arch="arm64")
        self.assertEqual([fn.start for fn in found], [0x1000, 0x101C, 0x1050])

    def test_linker_function_table_is_used(self):
        image = load(fixture("Demo"))
        self.assertEqual(image.function_starts, [0x1000, 0x101C, 0x1050])
        with mock.patch.object(functions, "discover", side_effect=AssertionError("heuristics used")):
            result = analysis.analyze_bytes(fixture("Demo"), "Demo")
        self.assertEqual(starts(result), [0x1000, 0x101C, 0x1050])

    def test_function_table_sizes_and_bounds(self):
        found = functions.from_starts([0x1010, 0x1000, 0x9000], 0x1000, 0x1040, exports=[0x1010], entry=0x1020)
        self.assertEqual([(fn.start, fn.size) for fn in found], [(0x1000, 16), (0x1010, 16), (0x1020, 32)])
        self.assertEqual(found[1].sources, ("export", "function_starts"))

    def test_function_table_decoder_is_bounded(self):
        self.assertEqual(macho._function_starts(b"\x04\x80\x01\x00\x04", 0, 5, 0x100), [0x104, 0x184])
        self.assertEqual(macho._function_starts(b"\x04\x80", 0, 99, 0), [4])
        self.assertEqual(macho._function_starts(b"\x04", 50, 10, 0), [])

    def test_imports_are_the_undefined_symbols(self):
        self.assertEqual(load(fixture("Demo")).imports, ["_puts", "dyld_stub_binder"])

    def test_fat_binary_matches_its_slice(self):
        thin = analysis.analyze_bytes(fixture("Demo"), "Demo")
        data = fat(fixture("Demo"))
        wide = analysis.analyze_bytes(data, "Demo")
        for kind in ("string", "function", "symbol", "section"):
            self.assertEqual(values(wide, kind), values(thin, kind))
        self.assertIn(URL, values(wide, "string"))
        section = next(f for f in wide.findings if f.value == "__TEXT,__cstring")
        offset = section.evidence[0].offset
        self.assertEqual(data[offset:offset + len(URL)], URL.encode())

    def test_ipa_frameworks_are_analysed(self):
        blob = fixture("Demo")
        data = ipa({"Demo": blob, "Info.plist": b"", "Frameworks/Kit.framework/Kit": blob,
                    "Frameworks/Kit.framework/Info.plist": b"", "Frameworks/libx.dylib": blob})
        result = analysis.analyze_bytes(data, "demo.ipa")
        self.assertEqual(result.status, "ok")
        self.assertIn("frameworks=2", values(result, "package")[0])
        self.assertEqual(sorted(values(result, "member")), [
            "macho:Payload/Demo.app/Demo", "macho:Payload/Demo.app/Frameworks/Kit.framework/Kit",
            "macho:Payload/Demo.app/Frameworks/libx.dylib"])

    def test_ipa_plugins_use_their_declared_executable(self):
        blob = fixture("Demo")
        plist = plistlib.dumps({"CFBundleExecutable": "ShareBin"})
        data = ipa({"Demo": blob, "Assets.car": b"x" * (len(blob) + 1),
                    "PlugIns/Share.appex/Info.plist": plist, "PlugIns/Share.appex/ShareBin": blob,
                    "PlugIns/Share.appex/Frameworks/In.framework/In": blob,
                    "Watch/W.app/W": blob, "Frameworks/Res.framework/data.bin": b"1"})
        parts = container.read_ipa(data)
        app = "Payload/Demo.app/"
        self.assertEqual(parts.binary_name, app + "Demo")
        self.assertEqual(parts.plugins, [app + "PlugIns/Share.appex/ShareBin", app + "Watch/W.app/W"])
        self.assertEqual(parts.frameworks, [app + "PlugIns/Share.appex/Frameworks/In.framework/In"])
        self.assertEqual(parts.skipped, [app + "Frameworks/Res.framework"])
        result = analysis.analyze_bytes(data, "demo.ipa")
        self.assertIn("frameworks=1;plugins=2", values(result, "package")[0])
        self.assertEqual(len(values(result, "member")), 4)

    def test_main_binary_follows_info_plist(self):
        data = ipa({"Info.plist": plistlib.dumps({"CFBundleExecutable": "Other"}),
                    "Other": fixture("Demo"), "Assets.car": b"x" * 99999})
        self.assertEqual(container.read_ipa(data).binary_name, "Payload/Demo.app/Other")

    def test_oversized_framework_is_reported(self):
        blob = fixture("Demo")
        data = ipa({"Demo": blob, "Frameworks/Kit.framework/Kit": blob})
        with mock.patch.object(container, "MAX_TOTAL_BYTES", len(blob)):
            result = analysis.analyze_bytes(data, "demo.ipa")
        self.assertEqual(result.status, "degraded")
        self.assertIn("package.member.too_large", [d.code for d in result.diagnostics])


class CapTests(unittest.TestCase):
    def setUp(self):
        self.dex = (ROOT / "fixtures" / "multi" / "classes.dex").read_bytes()

    def test_dex_strings_do_not_share_the_method_budget(self):
        with mock.patch.object(analysis, "MAX_DEX_ITEMS", 1):
            result = analysis.analyze_bytes(self.dex, "classes.dex")
        self.assertIn("hello from dex", values(result, "string"))
        cut = [d.params for d in result.diagnostics if d.code == "findings.truncated"]
        self.assertEqual(cut, [{"kind": "method", "shown": 1, "total": 3}])

    def test_dex_string_cap_is_reported(self):
        with mock.patch.object(analysis, "MAX_DEX_STRINGS", 1):
            result = analysis.analyze_bytes(self.dex, "classes.dex")
        self.assertEqual(len(values(result, "string")), 1)
        self.assertIn("string", [d.params.get("kind") for d in result.diagnostics])

    def test_string_cap_keeps_literal_sections(self):
        def item(address, section):
            return strings.ExtractedString(address, "text", "ascii", section, 4)
        items = [item(1, "__TEXT,__const"), item(2, "__TEXT,__cstring"), item(3, "__DATA,__data"),
                 item(4, "__TEXT,__cstring")]
        self.assertEqual([s.address for s in strings.limit_items(items, 3)], [1, 2, 4])
        self.assertEqual(strings.limit_items(items, 4), items)

    def test_api_counts_ignore_the_findings_limit(self):
        doc = api.analyze_bytes(fixture("libdemo64.so"), filename="libdemo64.so", findings_limit=2)
        self.assertEqual(len(doc["findings"]), 2)
        self.assertEqual(doc["counts"]["function"], 3)


if __name__ == "__main__":
    unittest.main()
