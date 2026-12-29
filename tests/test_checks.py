"""Security settings to review: what is listed, what is left out, and damaged input."""
import io
import plistlib
import random
import struct
import unittest
import zipfile
from pathlib import Path

from reversesuite import api, appdiff, checks, formats, loader, search
from reversesuite.formats import axml

MULTI, MOBILE, FROZEN = Path("fixtures/multi"), Path("fixtures/mobile"), Path("fixtures/frozen")
MAIN, LAUNCHER = "android.intent.action.MAIN", "android.intent.category.LAUNCHER"


def compiled(tree):
    """Binary XML from (tag, {attribute: str | bool | int}, [children])."""
    words = []

    def index(word):
        if word not in words:
            words.append(word)
        return words.index(word)

    def emit(node):
        tag, attributes, children = node
        body = b""
        for name, value in attributes.items():
            text = isinstance(value, str)
            kind, data = ((axml.TYPE_STRING, index(value)) if text else
                          (axml.TYPE_INT_BOOLEAN, 0xFFFFFFFF * value) if isinstance(value, bool) else
                          (axml.TYPE_INT_DEC, value))
            body += struct.pack("<IIIHBBI", axml.NO_INDEX, index(name), data if text else axml.NO_INDEX, 8, 0, kind, data)
        out = struct.pack("<HHIIIIIHHHHHH", axml.RES_XML_START_ELEMENT_TYPE, 16, 36 + len(body), 1, axml.NO_INDEX,
                          axml.NO_INDEX, index(tag), 20, 20, len(attributes), 0, 0, 0) + body
        return out + b"".join(map(emit, children)) + struct.pack(
            "<HHIIIII", axml.RES_XML_END_ELEMENT_TYPE, 16, 24, 1, axml.NO_INDEX, axml.NO_INDEX, index(tag))
    body = emit(tree)
    raw, offsets = b"", b""
    for word in words:
        offsets += struct.pack("<I", len(raw))
        raw += struct.pack("<H", len(word)) + word.encode("utf-16le") + b"\0\0"
    raw += b"\0" * (-len(raw) % 4)
    pool = struct.pack("<HHIIIIII", 1, 28, 28 + len(offsets) + len(raw), len(words), 0, 0, 28 + len(offsets), 0) + offsets + raw
    return struct.pack("<HHI", axml.RES_XML_TYPE, 8, 8 + len(pool) + len(body)) + pool + body


def manifest(application=None, parts=(), target=34):
    return compiled(("manifest", {"package": "com.demo"}, [
        ("uses-sdk", {"minSdkVersion": 21, "targetSdkVersion": target}, []),
        ("application", {"allowBackup": False, **(application or {})}, list(parts))]))


def intent(*names):
    return ("intent-filter", {}, [("action" if ".action." in name else "category", {"name": name}, []) for name in names])


def apk(manifest_data, extra=()):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as out:
        out.writestr("AndroidManifest.xml", manifest_data)
        out.writestr("classes.dex", (MULTI / "classes.dex").read_bytes())
        for name, data in dict(extra).items():
            out.writestr(name, data)
    return buffer.getvalue()


def listed(data, name="a.apk"):
    result = search.search(data, lambda value: True, name, ("check",))
    return {item.value for item in result.checks}


class AndroidTests(unittest.TestCase):
    def test_nothing_to_review(self):
        self.assertEqual(listed(apk(manifest())), set())

    def test_application_flags(self):
        data = apk(manifest({"debuggable": True, "allowBackup": True, "usesCleartextTraffic": True}))
        self.assertEqual(listed(data), {"App settings: debugging is allowed", "App settings: app data may be included in backups",
                                        "Network: unencrypted http:// is allowed"})

    def test_flags_stored_as_text(self):
        data = apk(manifest({"debuggable": "false", "allowBackup": "false", "usesCleartextTraffic": "true"}))
        self.assertEqual(listed(data), {"Network: unencrypted http:// is allowed"})

    def test_old_target_allows_cleartext_unless_turned_off(self):
        self.assertEqual(listed(apk(manifest(target=27))), {"Network: unencrypted http:// is allowed"})
        self.assertEqual(listed(apk(manifest({"usesCleartextTraffic": False}, target=27))), set())

    def test_network_config_is_found_under_any_name(self):
        def config(tag, value):
            return {"res/a1.xml": compiled(("network-security-config", {}, [(tag, {"cleartextTrafficPermitted": value}, [])]))}
        result = search.search(apk(manifest(), config("domain-config", True)), lambda value: True, "a.apk", ("check",))
        self.assertEqual([item.detail for item in result.checks], ["network security config: some sites"])
        self.assertEqual(listed(apk(manifest(), config("base-config", False))), set())

    def test_components_open_to_other_apps(self):
        parts = [("activity", {"name": "com.demo.Main", "exported": True}, [intent(MAIN, LAUNCHER)]),
                 ("activity", {"name": "com.demo.Open", "exported": True}, []),
                 ("activity", {"name": "com.demo.Closed", "exported": False}, [intent("x.action.VIEW")]),
                 ("service", {"name": "com.demo.Guarded", "exported": True, "permission": "p"}, []),
                 ("receiver", {"name": "com.demo.Filter"}, [intent("x.action.PING")]),
                 ("receiver", {"name": "com.demo.Private"}, [])]
        self.assertEqual(listed(apk(manifest(parts=parts))), {"Open to other apps: activity com.demo.Open",
                                                             "Open to other apps: receiver com.demo.Filter"})

    def test_signing(self):
        texts = ["CN=Android Debug, O=Android; APK signature v1"]
        self.assertEqual([c.category for c in checks.of_apk(b"", b"", texts)], [checks.SIGNING] * 2)
        self.assertEqual(checks.of_apk(b"", b"", ["CN=A; APK signature v1+v2"]), [])


class OtherFormatTests(unittest.TestCase):
    def test_info_plist_and_entitlements(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as out:
            out.writestr("Payload/Demo.app/Demo", (MOBILE / "Demo").read_bytes())
            out.writestr("Payload/Demo.app/Info.plist", plistlib.dumps({
                "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": False, "NSExceptionDomains": {
                    "old.example.com": {"NSExceptionAllowsInsecureHTTPLoads": True}}},
                "CFBundleURLTypes": [{"CFBundleURLSchemes": ["demo"]}], "UIFileSharingEnabled": True}))
        got = {value for value in listed(buffer.getvalue(), "a.ipa") if not value.startswith("Memory")}
        self.assertEqual(got, {"Network: unencrypted http:// is allowed for old.example.com", "Open to other apps: URL scheme demo",
                               "App settings: the Documents folder is visible to a connected computer"})
        self.assertEqual([c.text for c in checks.of_facts(["get-task-allow=true"], "Demo")], ["debugging is allowed"])
        self.assertEqual(checks.of_facts(["get-task-allow=false"]), [])

    def test_pe_protection_flags(self):
        data = bytearray((FROZEN / "b.exe").read_bytes())
        header = struct.unpack_from("<I", data, 0x3C)[0]
        flags = header + 24 + 70
        struct.pack_into("<H", data, flags, checks.PE_ASLR | checks.PE_DEP)
        self.assertEqual(listed(bytes(data), "b.exe"), set())
        struct.pack_into("<H", data, flags, 0)

        def texts(magic, kind):
            struct.pack_into("<H", data, header + 24, magic)
            struct.pack_into("<H", data, header + 22, kind)
            return {item.text.split(" (")[-1] for item in checks.of_pe(bytes(data), [])}
        self.assertEqual(texts(0x10B, 0x102), {"no ASLR)", "no DEP)"})
        self.assertEqual(texts(0x20B, 0x22), {"no ASLR)"})  # 64-bit programs always run with DEP
        self.assertEqual(texts(0x10B, 0x2102), {"no ASLR)"})  # a DLL follows its program

    def test_packed_code_section(self):
        data = bytearray((FROZEN / "b.exe").read_bytes())
        text = next(s for s in loader.sections(bytes(data)) if s.characteristics & checks.SECTION_EXECUTE)
        self.assertFalse(any(v.startswith(checks.PACKED) for v in listed(bytes(data), "b.exe")))
        data[text.raw_ptr:text.raw_ptr + text.raw_size] = random.Random(1).randbytes(text.raw_size)
        found = checks.of_pe(bytes(data), loader.sections(bytes(data)))
        self.assertIn(checks.PACKED, [item.category for item in found])

    def test_elf_executable_stack(self):
        data = bytearray((MOBILE / "libdemo64.so").read_bytes())
        image = formats.load(bytes(data), "x.so")
        before = checks.of_native(bytes(data), image)
        table, (size, count) = struct.unpack_from("<Q", data, 32)[0], struct.unpack_from("<HH", data, 54)
        self.assertGreater(count, 0)
        struct.pack_into("<II", data, table + (count - 1) * size, checks.ELF_STACK, 7)
        after = checks.of_native(bytes(data), image)
        self.assertNotIn("the stack is executable", [c.text for c in before])
        self.assertIn("the stack is executable", [c.text for c in after])

    def test_entropy(self):
        self.assertEqual((checks.entropy(b""), checks.entropy(b"a" * 9000), checks.entropy(bytes(range(256)) * 9)), (0.0, 0.0, 8.0))

    def test_damaged_input_is_reported(self):
        out = search.SearchResult("apk")
        search._check(out, "m", lambda: struct.unpack("<I", b""))
        self.assertEqual((out.status, out.diagnostics[0].code), ("degraded", "checks.unreadable"))


class WiringTests(unittest.TestCase):
    def test_versions_api_and_page(self):
        old, new = apk(manifest()), apk(manifest({"debuggable": True}))
        group = next(g for g in appdiff.compare(old, new, "a.apk", "b.apk").groups if g.kind == "check")
        self.assertEqual((group.added, group.removed), (["App settings: debugging is allowed"], []))
        doc = api.search_bytes(new, "", "a.apk", ["check"])
        self.assertEqual([(m["kind"], m["detail"]) for m in doc["matches"]], [("check", "android:debuggable=true")])
        self.assertIn('<option value="check">', api.UI_HTML)

    def test_other_kinds_skip_the_checks(self):
        result = search.search(apk(manifest({"debuggable": True})), lambda value: True, "a.apk", ("class",))
        self.assertEqual(({hit.kind for hit in result.hits}, result.checks), ({"class"}, []))


if __name__ == "__main__":
    unittest.main()
