"""The search command: every format, honest totals, safe console output."""
import contextlib
import io
import json
import re
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from reversesuite import analysis, cli, loader, search

FROZEN, MOBILE = Path("fixtures/frozen"), Path("fixtures/mobile")
URL = "https://demo.test/login"


def package(members):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, payload in members.items():
            archive.writestr(name, payload)
    return buffer.getvalue()


def find(data, query, name="", **options):
    return search.search(data, search.matcher(query), name, **options)


class SearchTests(unittest.TestCase):
    def test_pe_import_names_the_calling_functions(self):
        result = find((FROZEN / "b.exe").read_bytes(), "kernel32.dll!sleep", kinds=("import",))
        self.assertEqual([h.value for h in result.hits], ["KERNEL32.dll!Sleep"])
        self.assertIn(0x10EF, result.hits[0].sites)
        self.assertIn(0x108E, result.hits[0].functions)

    def test_pe_string_reports_where_it_is_used(self):
        data = (FROZEN / "b.exe").read_bytes()
        used = [h for h in find(data, "", kinds=("string",)).hits if h.sites]
        self.assertEqual(len(used), 20)  # the same count `analyze` reports
        self.assertTrue(all(h.functions for h in used))
        self.assertFalse(any(h.sites for h in find(data, "", kinds=("string",), xrefs=False).hits))

    def test_no_match_does_not_build_the_call_graph(self):
        with mock.patch.object(search.callgraph, "build", side_effect=AssertionError):
            self.assertEqual(find((FROZEN / "b.exe").read_bytes(), "no such text").hits, [])

    def test_package_members_and_file_names(self):
        data = package({"classes.dex": b"dex\n035\0" + b"\0" * 8, "assets/login.html": b"x",
                        "lib/arm64-v8a/libdemo.so": (MOBILE / "libdemo64.so").read_bytes()})
        result = find(data, "login", "demo.apk")
        self.assertEqual([(h.kind, h.member, h.value) for h in result.hits],
                         [("string", "arm64-v8a/libdemo.so", URL), ("file", "", "assets/login.html")])
        # The damaged dex is reported, and the other members are still searched.
        self.assertEqual(result.status, "degraded")
        self.assertIn("package.member.failed", [d.code for d in result.diagnostics])

    def test_results_are_not_cut_by_analyze_caps(self):
        data = (MOBILE / "libdemo64.so").read_bytes()
        with mock.patch.object(analysis, "MAX_IMAGE_STRINGS", 0), \
                mock.patch.object(analysis, "MAX_SYMBOL_FINDINGS", 0):
            self.assertIn(URL, [h.value for h in find(data, "demo").hits])

    def test_dex_separates_own_methods_from_called_ones(self):
        inventory = search.dex.DexInventory("035", method_names=["a.B.run", "javax.crypto.Cipher.getInstance"],
                                            methods=["a.B.run", "javax.crypto.Cipher.getInstance"],
                                            class_methods={"a.B": [0]})
        with mock.patch.object(search.dex, "parse", return_value=inventory):
            hits = search._dex(b"", "", search.KINDS, lambda value: True, 4)
        self.assertEqual([(h.kind, h.value) for h in hits],
                         [("method", "a.B.run"), ("method_ref", "javax.crypto.Cipher.getInstance")])

    def test_packed_file_warns_that_text_is_hidden(self):
        result = find((FROZEN / "b_packed.exe").read_bytes(), "sleep")
        self.assertEqual(result.status, "degraded")
        self.assertIn("pe.packed", [d.code for d in result.diagnostics])

    def test_matcher(self):
        self.assertTrue(search.matcher("ABC")("xabcx"))
        self.assertFalse(search.matcher("ABC", case_sensitive=True)("xabcx"))
        self.assertTrue(search.matcher("^a.c$", regex=True)("ABC"))
        self.assertFalse(search.matcher("a.c")("abc"))
        self.assertRaises(re.error, search.matcher, "(", True)

    def test_urls_drop_surrounding_punctuation(self):
        self.assertEqual(search.urls('see (https://a.test/x), "http://b.test/w_(y)" or wss://c.test.'),
                         ["https://a.test/x", "http://b.test/w_(y)", "wss://c.test"])

    def test_export_names_survive_a_damaged_table(self):
        self.assertEqual(loader.export_names((FROZEN / "b.exe").read_bytes()), ["compute", "compute2"])
        data = bytearray((FROZEN / "b.exe").read_bytes())
        e = int.from_bytes(data[0x3C:0x40], "little")
        for rva in (0x1000, 0x5000, 0xFFFFFFF0):
            data[e + 136:e + 144] = rva.to_bytes(4, "little") + b"\xff\0\0\0"
            self.assertIsInstance(loader.export_names(bytes(data)), list)


class CommandTests(unittest.TestCase):
    def run_cli(self, *argv, encoding="utf-8"):
        raw = io.BytesIO()
        out = io.TextIOWrapper(raw, encoding=encoding, newline="\n")
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = cli.main(["search", *map(str, argv)])
        out.flush()
        return code, raw.getvalue().decode(encoding)

    def test_json_reports_totals_past_the_limit(self):
        code, out = self.run_cli(FROZEN / "b.exe", "a", "--limit", "2", "--json")
        doc = json.loads(out)
        self.assertEqual((code, doc["shown"], len(doc["matches"])), (0, 2, 2))
        self.assertGreater(doc["total"], 2)
        self.assertEqual(sum(doc["counts"].values()), doc["total"])

    def test_text_output_groups_repeats_and_extracts_urls(self):
        library = (MOBILE / "libdemo64.so").read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "demo.apk"
            path.write_bytes(package({"classes.dex": b"", "lib/arm64-v8a/a.so": library,
                                      "lib/x86_64/a.so": library}))
            _code, out = self.run_cli(path, "demo.test", "--urls")
        self.assertIn("matches 2 (string=2), 1 distinct", out)
        self.assertEqual(out.count(URL), 1)
        self.assertIn("+1 more", out)

    def test_text_the_console_cannot_show_is_escaped(self):
        hit = search.Hit("string", "caf\u00e9 \u0e01\nnext")
        with mock.patch.object(search, "search", return_value=search.SearchResult("elf", hits=[hit])):
            _code, out = self.run_cli(MOBILE / "libdemo64.so", "x", encoding="ascii")
        self.assertIn("caf\\xe9 \\u0e01\\nnext", out)

    def test_exit_codes(self):
        exe = FROZEN / "b.exe"
        for argv, expected in (((exe, "zzzz"), 0), ((FROZEN / "b_packed.exe", "x"), 2),
                               ((MOBILE / "README.md", "x"), 3), ((exe,), 4), ((exe, "(", "--regex"), 4),
                               ((exe, "x", "--limit", "-1"), 4), ((FROZEN / "missing", "x"), 4)):
            with self.subTest(argv=argv):
                self.assertEqual(self.run_cli(*argv)[0], expected)


if __name__ == "__main__":
    unittest.main()
