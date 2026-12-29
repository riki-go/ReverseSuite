"""Signers, version data, Info.plist, resources, and where strings and APIs are used."""
import contextlib
import hashlib
import io
import plistlib
import struct
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from reversesuite import analysis, api, cli, identity, loader, refs, search
from reversesuite.formats import arsc, axml, dexgraph

MOBILE, MULTI, FROZEN = Path("fixtures/mobile"), Path("fixtures/multi"), Path("fixtures/frozen")
URL = "https://demo.test/login"


def der(tag, *parts):
    body = b"".join(parts)
    size = bytes([len(body)]) if len(body) < 128 else b"\x82" + struct.pack(">H", len(body))
    return bytes([tag]) + size + body


def name(common, org=""):
    pairs = [(b"\x55\x04\x03", common)] + ([(b"\x55\x04\x0a", org)] if org else [])
    return der(0x30, *[der(0x31, der(0x30, der(6, oid), der(0x0C, text.encode()))) for oid, text in pairs])


def cert(subject, issuer=None, serial=1):
    return der(0x30, der(0x30, der(0xA0, der(2, b"\2")), der(2, bytes([serial])), der(0x30),
                         issuer or subject, der(0x30, der(0x17, b"990102000000Z"), der(0x18, b"20500304000000Z")),
                         subject, der(0x30)), der(0x30), der(3, b"\0"))


def pkcs7(signer_issuer, serial, *certs):
    who = der(0x30, signer_issuer, der(2, bytes([serial])))
    signed = der(0x30, der(2, b"\1"), der(0x31), der(0x30), der(0xA0, *certs), der(0x31, der(0x30, der(2, b"\1"), who)))
    return der(0x30, der(6, b"\x2a"), der(0xA0, signed))


ROOT, LEAF = name("Demo Root"), name("Demo Signer", "Demo Ltd")
CHAIN = pkcs7(ROOT, 7, cert(ROOT), cert(LEAF, ROOT, 7))


def packed(*values):
    return b"".join(struct.pack("<I", len(value)) + value for value in values)


def signed_apk(raw, members=()):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for item, payload in dict(members).items():
            archive.writestr(item, payload)
    data = buffer.getvalue()
    at = struct.unpack_from("<I", data, data.rfind(b"PK\5\6") + 16)[0]
    signer = packed(packed(b"digest", packed(raw)) + b"") + packed(b"signatures", b"key")
    value = packed(packed(signer))
    pair = struct.pack("<QI", 4 + len(value), 0x7109871A) + value
    size = struct.pack("<Q", len(pair) + 24)
    block = size + pair + size + b"APK Sig Block 42"
    out = bytearray(data[:at] + block + data[at:])
    struct.pack_into("<I", out, out.rfind(b"PK\5\6") + 16, at + len(block))
    return bytes(out)


def pool(*texts):
    offsets, blob = [], b""
    for text in texts:
        offsets.append(len(blob))
        blob += bytes((len(text), len(text.encode()))) + text.encode() + b"\0"
    blob += b"\0" * (-len(blob) % 4)
    start = 28 + 4 * len(texts)
    return struct.pack("<HHIIIIII", 1, 28, start + len(blob), len(texts), 0, 0x100, start, 0) + struct.pack(
        "<%dI" % len(texts), *offsets) + blob


def table(*types):
    """resources.arsc with one 'string' type and one chunk per (language, entries, flags)."""
    names, keys = pool("string"), pool("app_name", "server")
    chunks = b""
    for language, entries, flags in types:
        body = b"".join(entries)
        starts = [sum(map(len, entries[:i])) for i in range(len(entries))]
        index = (b"".join(struct.pack("<HH", i, at // 4) for i, at in enumerate(starts)) if flags == 1
                 else struct.pack("<%dI" % len(starts), *starts))
        config = struct.pack("<II2s2s", 28, 0, language, b"\0\0") + b"\0" * 16
        chunks += struct.pack("<HHIBBHII", 0x201, 48, 48 + len(index) + len(body), 1, flags, 0, len(entries),
                              48 + len(index)) + config + index + body
    header = 288
    head = struct.pack("<HHII", 0x200, header, header + len(names) + len(keys) + len(chunks), 0x7F) + b"\0" * 256
    head += struct.pack("<IIIII", header, 0, header + len(names), 0, 0)
    values = pool("Demo", "https://api.demo.test/v1", "Demo TH")
    body = values + head + names + keys + chunks
    return struct.pack("<HHII", 2, 12, 12 + len(body), 1) + body


def simple(key, value):
    return struct.pack("<HHIHBBI", 8, 0, key, 8, 0, 3, value)


ARSC = table((b"\0\0", [simple(0, 0), simple(1, 1)], 0), (b"th", [simple(0, 2)], 1))


class CertificateTests(unittest.TestCase):
    def test_the_signer_is_picked_from_the_chain(self):
        found = identity.pkcs7_signers(CHAIN)
        self.assertEqual([c.subject for c in found], ["CN=Demo Signer, O=Demo Ltd"])
        self.assertEqual((found[0].issuer, found[0].since, found[0].until),
                         ("CN=Demo Root", "1999-01-02", "2050-03-04"))
        self.assertEqual(found[0].sha256, hashlib.sha256(cert(LEAF, ROOT, 7)).hexdigest())

    def test_indefinite_lengths_as_apple_writes_them(self):
        inner = CHAIN[4:]  # drop the outer SEQUENCE header (long form)
        self.assertEqual(len(identity.pkcs7_signers(b"\x30\x80" + inner + b"\0\0")), 1)

    def test_apk_schemes_are_merged_per_certificate(self):
        apk = signed_apk(cert(LEAF), {"META-INF/DEMO.RSA": pkcs7(LEAF, 1, cert(LEAF)), "classes.dex": b""})
        facts = identity.of_apk(apk)
        self.assertEqual((len(facts.items), facts.diagnostics), (1, []))
        self.assertIn("CN=Demo Signer, O=Demo Ltd; self-signed", facts.items[0].value)
        self.assertTrue(facts.items[0].value.endswith("APK signature v1+v2"))

    def test_damaged_signatures_are_reported_and_do_not_stop_the_analysis(self):
        apk = signed_apk(b"\x30\x05bad", {"AndroidManifest.xml": b"", "classes.dex": b""})
        result = analysis.analyze_bytes(apk, "a.apk", include_members=False)
        self.assertIn("identity.unreadable", [d.code for d in result.diagnostics])
        for size in range(0, len(CHAIN), 7):
            with self.subTest(size=size):
                facts = identity.Facts()
                facts.read("cut", lambda: identity.pkcs7_signers(CHAIN[:size]))
                self.assertEqual(len(facts.diagnostics), 1)

    def test_deep_nesting_is_refused(self):
        with self.assertRaises(ValueError):
            identity._tlv(b"\x30\x80" * 5000, 0)


class PeTests(unittest.TestCase):
    def test_pdb_path_and_authenticode(self):
        data = (FROZEN / "a.exe").read_bytes()
        self.assertTrue(any(f.value.startswith("PdbPath=") for f in identity.of_pe(data).items))
        signed = bytearray(data + b"\0" * (-len(data) % 8))
        at, header = len(signed), loader._u32(data, 0x3C)
        signed += struct.pack("<IHH", 8 + len(CHAIN), 0x200, 2) + CHAIN
        struct.pack_into("<II", signed, header + 24 + 112 + 4 * 8, at, 8 + len(CHAIN))
        doc = api.analyze_bytes(bytes(signed))
        self.assertEqual(doc["identity"][0]["kind"], "signer")
        self.assertIn("CN=Demo Signer", doc["identity"][0]["value"])

    def test_version_strings(self):
        def node(key, value=b"", text=0, *children):
            body = key.encode("utf-16-le") + b"\0\0"
            body += b"\0" * (-(6 + len(body)) % 4) + value
            for child in children:
                body += b"\0" * (-(6 + len(body)) % 4) + child
            return struct.pack("<HHH", 6 + len(body), len(value) // (2 if text else 1), text) + body
        text = "Demo Ltd\0".encode("utf-16-le")
        blob = node("VS_VERSION_INFO", b"\1" * 52, 0, node("StringFileInfo", b"", 1, node(
            "040904b0", b"", 1, node("CompanyName", text, 1), node("ProductName", text, 1))))
        self.assertEqual([(k, v) for k, v, _at in identity._version_nodes(blob, 0, len(blob))],
                         [("CompanyName", "Demo Ltd"), ("ProductName", "Demo Ltd")])


class IosTests(unittest.TestCase):
    def test_info_plist_of_app_and_extension(self):
        plist = {"CFBundleIdentifier": "test.demo", "Flags": {"A": True, "B": [1, 2]}, "Raw": b"xx"}
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("Payload/Demo.app/Demo", (MOBILE / "Demo").read_bytes())
            archive.writestr("Payload/Demo.app/Info.plist", plistlib.dumps(plist, fmt=plistlib.FMT_BINARY))
            archive.writestr("Payload/Demo.app/PlugIns/W.appex/W", (MOBILE / "Demo").read_bytes())
            archive.writestr("Payload/Demo.app/PlugIns/W.appex/Info.plist", plistlib.dumps({"CFBundleExecutable": "W"}))
        hits = search.search(buffer.getvalue(), lambda value: True, "a.ipa", ("info",)).hits
        self.assertEqual([h.value for h in hits if not h.member],
                         ["CFBundleIdentifier=test.demo", "Flags.A=true", "Flags.B=1, 2", "Raw=(2 bytes)",
                          "W.appex: CFBundleExecutable=W"])

    def test_entitlements_identifiers_and_signer(self):
        plist = plistlib.dumps({"get-task-allow": False, "groups": ["g.a", "g.b"]})
        directory = struct.pack(">IIIIIIIIIBBBBIII", 0xFADE0C02, 64, 0x20400, 0, 0, 52, 0, 0, 0, 0, 0, 0, 0, 0, 0, 56)
        directory = directory[:52].ljust(52, b"\0")
        directory = directory[:48] + struct.pack(">I", 57) + b"demo\0TEAM1\0\0"
        blobs = [(0, directory), (5, struct.pack(">II", 0xFADE7171, 8 + len(plist)) + plist),
                 (0x10000, struct.pack(">II", 0xFADE0B01, 8 + len(CHAIN)) + CHAIN)]
        index, body, at = b"", b"", 12 + 8 * len(blobs)
        for slot, blob in blobs:
            index += struct.pack(">II", slot, at + len(body))
            body += blob
        signature = struct.pack(">III", 0xFADE0CC0, at + len(body), len(blobs)) + index + body
        facts = identity.of_macho(b"pad!" + signature, (4, len(signature)))
        self.assertEqual(facts.diagnostics, [])
        self.assertEqual([(f.kind, f.value) for f in facts.items[:4]],
                         [("info", "SigningIdentifier=demo"), ("info", "TeamIdentifier=TEAM1"),
                          ("entitlement", "get-task-allow=false"), ("entitlement", "groups=g.a, g.b")])
        self.assertIn("CN=Demo Signer", facts.items[4].value)

    def test_arm64_string_and_api_use(self):
        hits = {h.value: h for h in search.search((MOBILE / "Demo").read_bytes(), lambda value: True, "Demo").hits
                if h.kind in ("string", "import")}
        self.assertEqual((hits[URL].sites, hits[URL].functions), ((0x1028,), (0x101C,)))
        self.assertEqual((hits["_puts"].sites, hits["_puts"].functions), ((0x1034, 0x103C), (0x101C,)))


class ArmTests(unittest.TestCase):
    def targets(self, *words):
        out = []
        refs.arm64_targets(struct.pack("<%dI" % len(words), *words), 0x1000, 0, {0x3}, lambda s, a: out.append((s, a)))
        return out

    def test_address_forms(self):
        adrp = 0xD0000008  # adrp x8, 0x3000
        self.assertEqual(self.targets(adrp, 0x91004100), [(0x1004, 0x3010)])  # add x0, x8, #0x10
        self.assertEqual(self.targets(adrp, 0xF9400501), [(0x1004, 0x3008)])  # ldr x1, [x8, #8]
        self.assertEqual(self.targets(0x10010000), [(0x1000, 0x3000)])  # adr x0, 0x3000
        self.assertEqual(self.targets(0x58010000), [(0x1000, 0x3000)])  # ldr x0, 0x3000

    def test_a_replaced_register_is_not_followed(self):
        adrp, add = 0xD0000008, 0x91004100
        for word, kept in ((0xD2800008, False),   # mov x8, #0
                           (0x94000000, False),   # bl: x8 does not survive a call
                           (0xD65F03C0, False),   # ret
                           (0xF90003E8, True),    # str x8, [sp]
                           (0x6F00E408, True)):   # movi v8.2d, #0
            with self.subTest(word=hex(word)):
                self.assertEqual(bool(self.targets(adrp, word, add)), kept)


class DexTests(unittest.TestCase):
    def test_users_of_strings_and_methods(self):
        def code(*units):
            return struct.pack("<HHHHII", 1, 0, 0, 0, 0, len(units)) + struct.pack("<%dH" % len(units), *units)
        # The array payload holds bytes that look like `const-string v0, 5`.
        first = code(0x001A, 5, 0x0071, 9, 0, 0x000E, 0x0300, 2, 2, 0, 0x001A, 5)
        second = code(0x001B, 5, 1, 0x000E, 0x0300, 2, 2, 0, 0x001A, 5)
        data = b"\0" * 16 + first + second
        offsets = {3: 16, 4: 16 + len(first)}
        self.assertEqual(refs.dex_users(data, offsets, {5, 0x10005}, {9}), ({5: [3], 0x10005: [4]}, {9: [3]}))
        self.assertEqual(refs.dex_users(data, offsets, {7}, set()), ({}, {}))

    def test_callers_from_every_dex_are_shown(self):
        first = search.Hit("method_ref", "a.B.c", "classes.dex", users=("x.A.run",))
        second = search.Hit("method_ref", "a.B.c", "classes2.dex", users=("x.B.run", "x.A.run"))
        with mock.patch.object(search, "search", return_value=search.SearchResult("apk", hits=[first, second])):
            row = api.search_bytes(b"", "a")["matches"][0]
        self.assertEqual((row["users"], row["user_count"], row["copies"]), (["x.A.run", "x.B.run"], 2, 2))

    def test_a_kind_alone_lists_everything_of_that_kind(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main(["search", str(FROZEN / "a.exe"), "--kind", "info"])
        self.assertEqual(code, 0)
        self.assertIn("PdbPath=", out.getvalue())

    def test_impossible_member_count_fails_quickly(self):
        data = bytearray((MULTI / "classes.dex").read_bytes())
        class_defs = struct.unpack_from("<I", data, 100)[0]
        class_data = struct.unpack_from("<I", data, class_defs + 24)[0]
        data[class_data:class_data + 5] = b"\xff\xff\xff\xff\x0f"
        result = search.search(bytes(data), search.matcher("demo"), "a.dex")
        self.assertEqual((result.status, result.diagnostics[-1].code), ("failed", "dex.class_data.truncated"))

    def test_large_array_payload_is_skipped_whole(self):
        units = (0x0300, 2, 0, 1) + (0x001A,) * 0x10000 + (0x000E,)
        self.assertEqual(list(dexgraph.walk(units)), [(4 + 0x10000, 0x0E)])

    def test_search_names_the_callers(self):
        data = (MULTI / "classes.dex").read_bytes()
        hits = search.search(data, search.matcher("currentTimeMillis"), "a.dex", ("method_ref",)).hits
        self.assertEqual(hits[0].users, ("com.demo.App.run",))
        self.assertEqual(hits[0].as_dict()["user_count"], 1)
        self.assertEqual(search.search(data, search.matcher("currentTimeMillis"), "a.dex", ("method_ref",),
                                       xrefs=False).hits[0].users, ())


class ResourceTests(unittest.TestCase):
    def test_names_languages_and_sparse_entries(self):
        self.assertEqual(arsc.strings(ARSC), [("string/app_name", "Demo"), ("string/server", "https://api.demo.test/v1"),
                                              ("string/app_name (th)", "Demo TH")])

    def test_compact_and_array_entries(self):
        compact = struct.pack("<HHI", 1, 0x0308, 1)
        array = struct.pack("<HHIII", 16, 1, 0, 0, 1) + struct.pack("<IHBBI", 0, 8, 0, 3, 0)
        self.assertEqual(arsc.strings(table((b"\0\0", [compact, array], 0))),
                         [("string/server", "https://api.demo.test/v1"), ("string/app_name", "Demo")])

    def test_url_search_reaches_resources_and_reports_damage(self):
        with zipfile.ZipFile(MULTI / "demo.apk") as archive:
            members = {item: archive.read(item) for item in archive.namelist()}
        apk = signed_apk(cert(LEAF), dict(members, **{"resources.arsc": ARSC}))
        hits = search.search_urls(apk, search.matcher("api.demo"), "a.apk").hits
        self.assertEqual([(h.kind, h.value, h.member) for h in hits],
                         [("resource", "https://api.demo.test/v1", "resources.arsc")])
        hits = search.search(apk, search.matcher("SyncService"), "a.apk", ("resource",)).hits
        self.assertEqual(hits[0].value, "service@name=com.demo.app.SyncService")
        broken = signed_apk(cert(LEAF), dict(members, **{"resources.arsc": ARSC[:-8]}))
        result = search.search(broken, search.matcher("api.demo"), "a.apk")
        self.assertEqual(result.status, "degraded")
        self.assertIn("apk.resources.unparsed", [d.code for d in result.diagnostics])

    def test_not_a_table(self):
        with self.assertRaises(axml.AxmlError):
            arsc.strings(b"\3\0\x08\0\x08\0\0\0")


if __name__ == "__main__":
    unittest.main()
