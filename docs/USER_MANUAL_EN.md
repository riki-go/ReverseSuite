# ReverseSuite v0.3.0 - User Manual (English)

ReverseSuite is a universal static binary analyzer. It scans PE, Mach-O (.ipa),
ELF (.so) and Android (.apk/.dex) files for functions, strings, call graphs and
diffs, and never executes the target file.

## Supported formats (0.3.0)

| Family | Extensions | What is analysed |
| --- | --- | --- |
| Windows PE | `.exe` `.dll` `.sys` | sections, imports/exports, strings + xref, functions, call graph, diff, report. x86 and x64; ARM64 lists functions and strings only. Packed and .NET files are reported by a diagnostic, their code is not analysed |
| iOS Mach-O | `.ipa`, Mach-O | IPA unpacking, embedded frameworks, dylibs and app extensions, fat slices, function table (`LC_FUNCTION_STARTS`), `__TEXT,__text`, `__cstring`, symbols, ARM64 prologues, `cryptid` |
| Android APK | `.apk` | manifest presence, every `classes*.dex`, every `lib/<abi>/*.so` |
| Dalvik DEX | `.dex` | classes, methods, fields, string table (no bytecode disassembly) |
| ELF | `.so`, Linux | x86 / x86-64 / ARM / AArch64 sections, dynsym, imports, ARM64, ARM/Thumb and x86 functions (checked against unwind tables) |

Detection is magic-byte based, so a renamed file is still classified correctly.

---

## 1. Installation

1. **Remove old versions** - Settings > Apps > Installed apps > search `ReverseSuite` > Uninstall
2. **Install** - open `ReverseSuite_0.3.0_x64_en-US.msi` and follow the wizard
3. **Launch** - Start menu > type `ReverseSuite` > Enter

> The MSI is not code-signed. If SmartScreen warns, choose **More info** > **Run anyway**.

---

## 2. Screen overview

- **Status bar** (top left): `connected` (green) means the backend is ready;
  `checking...` or `token required` means the backend is not reachable (see section 7).
- **Analyze** - analyse a single file.
- **Search** - find text, APIs, names or URLs inside the file chosen under Analyze.
- **Diff & Report** - compare two files and download a report.
- **Graph** - interactive view of the call graph or the diff.

---

## 3. Analyze

Three ways to feed a file:

1. Type an absolute path, e.g. `D:\samples\b.exe`, `D:\samples\app.apk`, `D:\samples\MyApp.ipa`
2. Type a URL starting with `http://` or `https://` (downloaded to a temp folder, removed afterwards)
3. Drag a file from Explorer into the box, or press **browse...**

Reading the output:

- `status` - `ok` on success
- `size` - file size in bytes
- `findings` - total findings
- `diagnostics: findings.truncated` - a list hit its cap; the JSON says how many were left out
- `functions` - discovered functions
- `edges` - resolved call-graph edges (`imports`, `indirect`)
- `about this file` - signer certificate, version data, Info.plist and entitlements. Certificates
  are read, not verified. No signer line does not prove a file is unsigned: Windows keeps
  the signatures of many of its own files in separate catalogs
- `diagnostics` - warnings such as `text_too_large_for_functions` (the `.text` section is
  larger than 32 MB, so function discovery and xref are skipped; string extraction still runs)

---

### Search

Choose a file in the Analyze box (there is no need to press **analyze**), type the text
under **Search** and press Enter or **search**.

- The list next to the box limits the search, e.g. *APIs it calls* or *packaged file names*.
- **URLs only** lists the URLs in the file; leave the text empty to list them all.
- *found in* is the member and address; *used by* lists what uses the match: methods in
  Android dex files, functions in x86/x64 PE and in ARM64 iOS apps and `.so` files.
- An empty *used by* means no direct use was found, not that the item is unused: tables,
  reflection and pointers built at run time are not followed.
- *app resources* is the text in `resources.arsc` and the compiled XML files, as `name=text`.
- Up to 200 results are shown and the count above the table is always complete.
- Read the warnings before concluding that something is absent: a packed file hides its text.

### Search from the command line

`search` finds text in any supported file without producing the full JSON:

```powershell
python -m reversesuite.cli search app.apk "api.example.com"
python -m reversesuite.cli search app.apk --urls
python -m reversesuite.cli search app.exe CreateFile --kind import
python -m reversesuite.cli search app.ipa --kind signer --kind entitlement
python -m reversesuite.cli search app.apk --kind library --limit 0
python -m reversesuite.cli search app.apk --kind check --limit 0
```

It covers strings, imports, exports, symbols, classes, methods, fields, permissions,
components, Android resources, signer and app information (`--kind signer`, `info`,
`entitlement`) and packaged file names. It also lists the code that uses each match. Printing stops at 100 results (`--limit 0` shows all); the total
is always complete.

`--kind library` (**libraries and SDKs** on the screen) lists the known advertising, analytics,
crash-reporting, networking and other libraries in the file, with the evidence, and with the version
when the file states it. "Not identified" is third-party code the program has no name for, and
"Declared dependency" is what the package itself lists. A match means the code is there, not that the
app uses it. Renamed (obfuscated) code and Swift libraries built into the main binary can be missed.

`--kind check` (**security settings to review** on the screen) lists declared settings worth a look:
debugging or backups allowed, unencrypted `http://` allowed, components and URL schemes that other apps
can open, debug or old-style signing, missing memory protection (ASLR, DEP, writable code), and code
sections that look packed or encrypted. Many are normal - a share screen has to be open to other apps.
An entry is a reason to look, not proof of a weakness, and an empty list does not mean the file is safe.
It does not look for keys or passwords in the code.

## 4. Diff & Report

1. **Left binary path** - first version (path, URL or browse)
2. **Right binary path** - second version
3. **ignore thunks** - recommended for MSVC builds: hides linker thunks that add noise
4. Press **run diff**

Output:

- `nodes +X -Y ~Z` - functions added, removed, moved
- `edges +X -Y =Z` - edges added, removed, unchanged

For two versions of an Android or iOS app (also `.dex`, `.so`, Mach-O) the same button lists what
was added, removed or changed: app information, signer, permissions, components, entitlements,
URLs, packaged files, APIs, classes, methods, resources and text. Both files must be the same kind.
The screen shows up to 100 entries per list; `diff --json` on the command line gives all of them.

It compares names and contents, not code: a method that kept its name but does something else is
not listed (its `.dex` file shows as changed), and names re-obfuscated between versions appear as
both added and removed. A new signer or a different package name is pointed out.

Press **download report** to save an HTML report (Markdown is available through the API).

---

## 5. Graph

- `view call graph` - graph of the last analysed file
- `view diff graph` - diff graph (green = added, red = removed)
- `export svg` / `export png` - download the current graph
- `clear` - clear the canvas

Interaction: drag nodes, pan the background, zoom with the mouse wheel. The layout is
force-directed, and large graphs are capped at the first 400 nodes (the status line says so).

---

## 6. Security limits

- **URL fetching (SSRF guard)** - private, link-local and reserved targets are blocked;
  loopback (`127.0.0.1`) is allowed for local fixtures. `--allow-private-urls` lifts the
  restriction when running the backend from the CLI.
- **Size cap** - URL downloads are limited to 256 MB, 30 s timeout, and must start with `MZ`.
- **Temp cleanup** - downloaded/uploaded files are removed by an `atexit` hook and expire
  after 15 minutes; a force-killed process may leave files in `%TEMP%`.
- **Rate limit** - 60 requests per minute per client (`429 rate_limited`).
- **Token** - sent only in the `Authorization: Bearer ...` header, never in the URL.

---

## 7. Troubleshooting

**The app stays on `checking...`**
- The Python sidecar did not start. Close and reopen the app once.
- If it persists, read `%LOCALAPPDATA%\ReverseSuite\desktop.log`.

**`path rejected: it must be inside the allowed root folder`**
- You are running 0.2.0 or older, or the backend was started with `--root`.
- Update to 0.2.1, which accepts any absolute path and URLs.

**The graph is unreadable**
- Zoom in, or export SVG and inspect it in an image viewer.

**`429 rate_limited`**
- Wait a minute, or raise `--rate-limit` when starting the backend.

---

ReverseSuite v0.3.0 - Proprietary License.

## Clean uninstall

The MSI keeps `%LOCALAPPDATA%\ReverseSuite` and `%LOCALAPPDATA%\com.reversesuite.desktop`. Use the packaged script to remove them as well:

```powershell
powershell -ExecutionPolicy Bypass -File uninstall-clean.ps1
powershell -ExecutionPolicy Bypass -File uninstall-clean.ps1 -KeepUserData
```
