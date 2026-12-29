"""Comparing two versions of an app: what changed, honest counts, safe reports."""
import contextlib
import io
import json
import plistlib
import tempfile
import unittest
import zipfile
from pathlib import Path

from reversesuite import api, appdiff, cli, report
from test_identity import ARSC, LEAF, ROOT, cert, signed_apk

MOBILE, MULTI, FROZEN = Path("fixtures/mobile"), Path("fixtures/multi"), Path("fixtures/frozen")


def members():
    with zipfile.ZipFile(MULTI / "demo.apk") as archive:
        return {name: archive.read(name) for name in archive.namelist()}


def groups(result):
    return {group.kind: group for group in result.groups}


OLD = signed_apk(cert(LEAF), members())


def newer():
    changed = members()
    changed["AndroidManifest.xml"] = changed["AndroidManifest.xml"].replace(b"READ_CONTACTS", b"READ_CALENDAR").replace(
        b"1.2.3", b"1.3.0")
    changed["resources.arsc"] = ARSC
    changed["assets/<b>new</b>.txt"] = b"x"
    changed.pop("lib/x86_64/libdemo.so")
    return signed_apk(cert(LEAF), changed)


class AppDiffTests(unittest.TestCase):
    def test_what_changed_between_two_versions(self):
        result = appdiff.compare(OLD, newer(), "a.apk", "b.apk")
        found = groups(result)
        self.assertEqual((result.format, result.status, result.identical), ("apk", "ok", False))
        self.assertEqual((found["permission"].added, found["permission"].removed),
                         (["android.permission.READ_CALENDAR"], ["android.permission.READ_CONTACTS"]))
        self.assertIn(("versionName", "1.2.3", "1.3.0"), found["about"].changed)
        self.assertEqual(found["url"].added, ["https://api.demo.test/v1"])
        self.assertIn("lib/x86_64/libdemo.so", found["file"].removed)
        self.assertEqual([name for name, _a, _b in found["file"].changed], ["AndroidManifest.xml"])
        self.assertEqual(result.diagnostics, [])

    def test_identical_files(self):
        result = appdiff.compare(OLD, OLD, "a.apk", "b.apk")
        self.assertTrue(result.identical)
        self.assertFalse(any(g.added or g.removed or g.changed for g in result.groups))
        self.assertIn("The files are identical.", report.render_inventory(result))

    def test_another_signer_is_pointed_out(self):
        result = appdiff.compare(OLD, signed_apk(cert(ROOT), members()), "a.apk", "b.apk")
        self.assertEqual([d.code for d in result.diagnostics], ["appdiff.signer_changed"])
        self.assertEqual((len(groups(result)["signer"].added), len(groups(result)["signer"].removed)), (1, 1))

    def test_ios_versions(self):
        def ipa(version, identifier="test.demo"):
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w") as archive:
                archive.writestr("Payload/Demo.app/Demo", (MOBILE / "Demo").read_bytes())
                archive.writestr("Payload/Demo.app/Info.plist", plistlib.dumps(
                    {"CFBundleIdentifier": identifier, "CFBundleShortVersionString": version}))
            return buffer.getvalue()
        result = appdiff.compare(ipa("1.0"), ipa("1.1"), "a.ipa", "b.ipa")
        self.assertEqual(groups(result)["about"].changed, [("CFBundleShortVersionString", "1.0", "1.1")])
        self.assertEqual((groups(result)["url"].unchanged, groups(result)["api"].unchanged), (1, 2))
        other = appdiff.compare(ipa("1.0"), ipa("1.0", "test.other"), "a.ipa", "b.ipa")
        self.assertEqual([d.code for d in other.diagnostics], ["appdiff.different_app"])

    def test_unreadable_member_is_not_silently_a_removal(self):
        broken = dict(members(), **{"classes.dex": b"dex\n035\0" + b"\0" * 8})
        result = appdiff.compare(OLD, signed_apk(cert(LEAF), broken), "a.apk", "b.apk")
        self.assertEqual(result.status, "degraded")
        self.assertTrue(any(d.message.startswith("right: ") for d in result.diagnostics))

    def test_refuses_files_of_different_kinds(self):
        for other, name in (((MULTI / "classes.dex").read_bytes(), "a.dex"), ((FROZEN / "b.exe").read_bytes(), "b.exe")):
            with self.subTest(name=name), self.assertRaises(ValueError):
                appdiff.compare(OLD, other, "a.apk", name)

    def test_limit_cuts_lists_and_not_counts(self):
        group = appdiff.Group("url", "URLs", added=["a", "b", "c"]).as_dict(1)
        self.assertEqual((group["added"], group["counts"]["added"]), (["a"], 3))

    def test_reports_escape_untrusted_names(self):
        result = appdiff.compare(OLD, newer(), "a.apk", "b.apk")
        text = report.render_inventory(result, "<i>a</i>", "b", "html")
        self.assertNotIn("<b>new", text)
        self.assertNotIn("<i>", text)
        self.assertIn("assets/&lt;b&gt;new&lt;/b&gt;.txt", text)
        self.assertEqual(text, report.render_inventory(result, "<i>a</i>", "b", "html"))
        result.groups[0].added.append("x`\n# fake heading")
        self.assertNotIn("\n# fake", report.render_inventory(result))
        with self.assertRaises(ValueError):
            report.render_inventory(result, fmt="pdf")

    def test_cli_diff_and_report(self):
        with tempfile.TemporaryDirectory(dir="build") as folder:
            left, right, out = (str(Path(folder) / name) for name in ("a.apk", "b.apk", "r.html"))
            Path(left).write_bytes(OLD)
            Path(right).write_bytes(newer())

            def run(*argv):
                text = io.StringIO()
                with contextlib.redirect_stdout(text), contextlib.redirect_stderr(text):
                    return cli.main(list(argv)), text.getvalue()
            code, text = run("diff", left, right)
            self.assertEqual(code, 0)
            self.assertIn("+ android.permission.READ_CALENDAR", text)
            code, text = run("diff", left, right, "--json")
            self.assertEqual(json.loads(text)["mode"], "inventory")
            code, text = run("report", left, right, "--format", "html", "--out", out)
            self.assertEqual(code, 0)
            self.assertIn("ReverseSuite app comparison", Path(out).read_text(encoding="utf-8"))
            self.assertEqual(run("diff", left, str(FROZEN / "b.exe"))[0], 4)


class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.token, _thread = api.serve(None, upload_parent=Path("build/api-uploads").resolve())

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def post(self, route, **payload):
        import urllib.error
        import urllib.request
        request = urllib.request.Request("http://127.0.0.1:%d%s" % (self.server.server_address[1], route),
                                         json.dumps(payload).encode(), {"Authorization": "Bearer " + self.token})
        try:
            with urllib.request.urlopen(request, timeout=30) as reply:
                return reply.status, reply.read().decode()
        except urllib.error.HTTPError as reply:
            with reply:
                return reply.code, reply.read().decode()

    def test_diff_and_report_routes(self):
        app, dex = str((MULTI / "demo.apk").resolve()), str((MULTI / "classes.dex").resolve())
        status, text = self.post("/diff", left_path=app, right_path=app)
        self.assertEqual((status, json.loads(text)["mode"], json.loads(text)["identical"]), (200, "inventory", True))
        status, text = self.post("/report", left_path=app, right_path=app, format="html")
        self.assertEqual(status, 200)
        self.assertIn("The files are identical.", text)
        status, text = self.post("/diff", left_path=app, right_path=dex)
        self.assertEqual((status, json.loads(text)["error"]), (400, "different_formats"))

    def test_page_sends_uploads_to_the_report(self):
        self.assertEqual(api.UI_HTML.count('left_upload_id: uploaded.left || ""'), 2)


if __name__ == "__main__":
    unittest.main()
