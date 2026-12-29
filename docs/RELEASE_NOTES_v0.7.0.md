# ReverseSuite v0.7.0 - Release Notes

Released: 2026-12-30

Feature release: find things in a file, compare app versions, and see who made an app and what it is built from. No breaking CLI or API changes.

## New

- **Search** (`search`, `POST /search`, and a Search box on the screen): strings, names, Android resources, permissions and packaged files in every supported format, with the code that uses each match.
- **Identity data:** signing certificates, Windows version data, Info.plist and entitlements. They are read, not verified.
- **App comparison:** `diff` and `report` now accept two versions of an Android or iOS app (also `.dex`, `.so`, Mach-O) and list what was added, removed or changed.
- **Libraries and SDKs** (`search --kind library`): known advertising, analytics, crash-reporting, networking and other libraries, with the evidence and the version when the file states it.
- **Security settings to review** (`search --kind check`): debugging, backups, unencrypted traffic, components open to other apps, signing, memory protection and packed code. An entry is a reason to look, not proof of a weakness.
- `build/publish-github.ps1` publishes from the private workspace without rewriting history.

## Fixed

- A damaged file inside an `.apk` or `.ipa` is reported instead of raising an error.
- Manifest settings stored as the text `false` are no longer read as true.
- Damaged class counts in a `.dex` file no longer make the reader hang.
- The report of two uploaded files now uses those files.

## Verification

- Unit tests: **329/329 passing** (247 at 0.6.1)

## Known limitations

- A comparison covers names and contents, not the code inside a method.
- Renamed (obfuscated) code and Swift libraries built into the main binary can be missed by library detection.
- Windows ARM64 returns functions and strings only.
