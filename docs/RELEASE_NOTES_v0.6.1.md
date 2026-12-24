# ReverseSuite v0.6.1 - Release Notes

Released: 2026-12-25

Maintenance release: real-binary coverage for Windows PE, Android and iOS, plus crash fixes found on real files. No CLI or API breaking changes.

## New and improved

- **Windows PE 32-bit support.** A new 32-bit code reader (`pe_code.py`) decodes x86 code and resolves calls, imports and referenced strings. Function discovery now also uses `.pdata`, Control Flow Guard tables and relocations, and delay-import thunks are resolved.
- **The code reader no longer stops silently on undecodable bytes.** It used to drop the rest of the code after the first bad byte; it now continues and reports what it could not decode. Effect on system files:

| File | functions before | functions after |
|---|---|---|
| `where.exe` 32-bit | 1 | 116 |
| `notepad.exe` 32-bit | 1 | 622 |
| `crypt32.dll` 32-bit | 286 | 4,072 |
| `notepad.exe` 64-bit | 431 | 494 |
| `crypt32.dll` 64-bit | 602 | 3,929 |

- **Compressed, .NET and code-less files** now produce a clear warning instead of a crash or misleading output.
- **Android:** DEX strings, classes and methods are no longer truncated in typical apps; `.so` function detection is better (ARM/Thumb, unwind tables); `.rodata` strings are more complete.
- **iOS:** `LC_FUNCTION_STARTS` is used, imports are corrected, and frameworks/plugins inside `.ipa` files are read.
- **Stability:** unusable evidence (for example an ELF section mapped below the base address) is skipped instead of crashing on real APKs.

## Verification

- Unit tests: **247/247 passing** (205 at 0.6.0; +42 new tests, including `tests/test_pe_windows.py` and `tests/test_mobile_regressions.py`)
- New mobile fixtures under `fixtures/mobile/` (small ELF, Mach-O stub and `.tbd`)

## Known limitations

- Windows ARM64 returns functions and strings only (tested on synthetic files).
- `--valueflow` is available for x64 only.
- Mixed ARM/Thumb 32-bit ELF files are not fully reliable yet.
