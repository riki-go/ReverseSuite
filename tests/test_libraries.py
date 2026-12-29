"""Known libraries and SDKs: what counts as evidence, versions, and honest gaps."""
import io
import json
import unittest
import zipfile
from pathlib import Path

from reversesuite import api, appdiff, libraries, search

MULTI, MOBILE, FROZEN = Path("fixtures/multi"), Path("fixtures/mobile"), Path("fixtures/frozen")


def found(collector):
    return {item.value: item for item in collector.result()}


def collect(classes=(), packages=()):
    return found(libraries.Collector(set(classes), tuple(packages)))


def archive(source, extra):
    buffer = io.BytesIO()
    with zipfile.ZipFile(source) as old, zipfile.ZipFile(buffer, "w") as new:
        for name in old.namelist():
            new.writestr(name, old.read(name))
        for name, data in extra.items():
            new.writestr(name, data)
    return buffer.getvalue()


def find(data, name="a.apk"):
    return search.search(data, lambda value: True, name, ("library",))


class CollectorTests(unittest.TestCase):
    def test_the_most_specific_package_wins(self):
        got = collect(["com.google.android.gms.ads.AdView", "com.google.android.gms.common.Api"])
        self.assertEqual(set(got), {"Advertising: Google Mobile Ads (AdMob)", "Utilities: Google Play services"})
        self.assertEqual(got["Advertising: Google Mobile Ads (AdMob)"].detail, "com.google.android.gms.ads (1 class)")

    def test_a_name_that_only_starts_alike_is_no_match(self):
        self.assertEqual(collect(["okhttp3x.Call", "com.adjust.sdkfake.A", "coil", "com.flurryish.B"]), {})

    def test_other_code_leaves_out_the_app_and_the_platform(self):
        names = ["%s.C%d" % (package, i) for i in range(10)
                 for package in ("com.demo.app.ui", "org.thing.core", "java.util.x", "a.b.c")]
        self.assertEqual(set(collect(names, ["com.demo.app"])), {"Not identified: org.thing"})
        self.assertEqual(collect(names[:20], ["com.demo.app", "org.thing"]), {})

    def test_shortened_names_are_noticed(self):
        self.assertTrue(libraries.Collector({"a.b%d.c" % i for i in range(300)}).renamed)
        self.assertFalse(libraries.Collector({"com.x.Name%d$a" % i for i in range(300)}).renamed)

    def test_text_left_by_static_libraries(self):
        collector = libraries.Collector()
        collector.add_strings([(".rodata", " deflate 1.2.13 Copyright 1995-2022 Jean-loup Gailly and Mark Adler "),
                               (".rodata", "OpenSSL 3.0.2 15 Mar 2022"), (".rodata", "needs OpenSSL 1.1.1 or later"),
                               (".rodata", "go1.21.5"), (".rodata", "go1.21.5x")], "lib/libx.so")
        got = found(collector)
        self.assertEqual({name: item.version for name, item in got.items()},
                         {"Data and storage: zlib": "1.2.13", "Security and crypto: OpenSSL": "3.0.2",
                          "Language and runtime: Go": "1.21.5"})
        self.assertIn("libx.so", got["Data and storage: zlib"].detail)

    def test_objective_c_classes(self):
        collector = libraries.Collector()
        collector.add_strings([("__TEXT,__objc_classname", "GADBannerView"), ("__TEXT,__cstring", "FBAdView")])
        collector.add_symbols(["_OBJC_CLASS_$_FIRCrashlytics", "FIRMessaging"])
        self.assertEqual(set(found(collector)),
                         {"Advertising: Google Mobile Ads (AdMob)", "Crash reporting: Firebase Crashlytics"})

    def test_native_file_names(self):
        collector = libraries.Collector()
        for name in ("arm64-v8a/libflutter.so", "VCRUNTIME140_1.dll", "libcrypto-3-x64.dll", "mylibflutter.so"):
            collector.add_file(name)
        self.assertEqual(set(found(collector)), {"App framework: Flutter", "Language and runtime: Visual C++ runtime",
                                                 "Security and crypto: OpenSSL"})

    def test_table_is_consistent(self):
        names = [row[1] for row in libraries._TABLE]
        self.assertEqual(len(names), len(set(names)))
        for column in range(2, 5):
            keys = [key for row in libraries._TABLE for key in row[column].split()]
            self.assertEqual(len(keys), len(set(keys)))


class FileTests(unittest.TestCase):
    META = {"META-INF/androidx.core_core.version": "1.9.0\n",
            "firebase-ads.properties": "version=22.1.0\nclient=firebase-ads\n",
            "META-INF/maven/com.x/y/pom.properties": "#c\ngroupId=com.x\nartifactId=y\nversion=3.1\n",
            "META-INF/bad_bad.version": "task ':x' property 'version'",
            "assets/aboutlibraries.json": json.dumps({"libraries": [{"uniqueId": "io.z:z", "artifactVersion": "2.0"}]})}

    def test_declared_dependencies_and_versions(self):
        got = {item.name: item.version for item in find(archive(MULTI / "demo.apk", self.META)).libraries
               if item.category == libraries.DECLARED}
        self.assertEqual(got, {"androidx.core:core": "1.9.0", "firebase-ads": "22.1.0", "com.x:y": "3.1",
                               "io.z:z": "2.0", "bad:bad": ""})

    def test_damaged_metadata_is_reported_and_harmless(self):
        for bad in ("{", "[]", '{"libraries": [3]}'):
            result = find(archive(MULTI / "demo.apk", {"assets/aboutlibraries.json": bad}))
            self.assertEqual((result.status, [d.code for d in result.diagnostics]), ("ok", ["libraries.metadata.unread"]))

    def test_damaged_member_fails_with_a_reason(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as out:
            out.writestr("classes.dex", (MULTI / "classes.dex").read_bytes())
        data = bytearray(buffer.getvalue())
        data[60:90] = b"\xff" * 30
        result = find(bytes(data))
        self.assertEqual((result.status, result.diagnostics[-1].code), ("failed", "zip.member.unreadable"))

    def test_damaged_info_plist_does_not_stop_the_rest(self):
        with zipfile.ZipFile(MULTI / "demo.ipa") as source:
            files = {name: source.read(name) for name in source.namelist()}
        plist = b"<plist>" + bytes(range(256)) * 4
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as out:
            out.writestr("Payload/Demo.app/Info.plist", plist)
            for name, content in files.items():
                if not name.endswith("Info.plist"):
                    out.writestr(name, content, zipfile.ZIP_STORED)
        data = bytearray(buffer.getvalue())
        data[70:110] = b"\xff" * 40
        result = search.search(bytes(data), lambda value: True, "a.ipa")
        self.assertNotEqual(result.status, "failed")
        self.assertTrue(any("Info.plist" in d.message for d in result.diagnostics))
        self.assertTrue(result.hits)

    def test_ios_package(self):
        data = archive(MULTI / "demo.ipa", {
            "Payload/Demo.app/Frameworks/Alamofire.framework/Info.plist": "x",
            "Payload/Demo.app/Some_Some.bundle/Info.plist": "x"})
        self.assertEqual({"Networking: Alamofire", "Not identified: Some"} - {h.value for h in find(data, "a.ipa").hits}, set())

    def test_other_kinds_do_not_look_for_libraries(self):
        result = search.search((MULTI / "demo.apk").read_bytes(), lambda value: True, "a.apk", ("class",))
        self.assertEqual((result.libraries, {hit.kind for hit in result.hits}), ([], {"class"}))

    def test_library_kind_alone_returns_no_strings(self):
        for path in (FROZEN / "b.exe", MOBILE / "libdemo64.so", MOBILE / "Demo", MULTI / "classes.dex"):
            with self.subTest(path=path):
                self.assertLessEqual({hit.kind for hit in find(path.read_bytes(), str(path)).hits}, {"library"})

    def test_upgrade_between_versions(self):
        old, new = (archive(MULTI / "demo.apk", {"META-INF/androidx.core_core.version": v}) for v in ("1.9.0", "1.10.0"))
        group = next(g for g in appdiff.compare(old, new, "a.apk", "b.apk").groups if g.kind == "library")
        self.assertEqual(group.changed, [("Declared dependency: androidx.core:core", "1.9.0", "1.10.0")])

    def test_api_row_and_page(self):
        doc = api.search_bytes(archive(MULTI / "demo.apk", self.META), "androidx", "a.apk", ["library"])
        self.assertEqual(doc["matches"][0]["detail"], "version 1.9.0; listed in the package")
        self.assertIn('<option value="library">', api.UI_HTML)


if __name__ == "__main__":
    unittest.main()
