---
name: reversesuite
description: Static multi-format analysis with ReverseSuite - Windows PE, iOS Mach-O (.ipa), Android (.apk/.dex/.so), strings, functions, call graphs, diffs and reports.
---

# ReverseSuite

## Overview

สแตติกวิเคราะห์ไบแนรี (ไม่รันไฟล์เป้าหมาย) รองรับ 4 ตระกูลไฟล์:

- **Windows PE** - `.exe` / `.dll` / `.sys` (x86/x64/ARM64): import (รวม delay import), export, section, strings + xref, function discovery (ใช้ `.pdata`, ตาราง Control Flow Guard และ relocation ช่วย), call graph, diff, report; ARM64 ได้เฉพาะรายชื่อฟังก์ชันกับ strings ไม่มี call graph/xref
- **iOS Mach-O** - `.ipa` (แตก ZIP อัตโนมัติ) หรือ Mach-O เดี่ยว: วิเคราะห์ทั้งไฟล์หลักและ `Frameworks/*.framework` / `*.dylib` / `PlugIns/*.appex` / watch app, thin/fat, ฟังก์ชันจาก `LC_FUNCTION_STARTS` (ถ้าไม่มีใช้ arm64 prologue + `bl` call targets), `__cstring` strings, FairPlay `cryptid` detection
- **Android** - `.apk` (แตก ZIP): ถอด binary `AndroidManifest.xml` (package, version, min/target SDK, permissions, components + exported, debuggable/allowBackup) + `classes*.dex` inventory + method-level call graph (invoke edges, framework hidden) + `lib/<abi>/*.so` ผ่าน ELF loader
- **Android/Linux ELF** - `.so` (arm64, x86_64, x86, arm): sections, dynsym, imports, ฟังก์ชัน ARM64, ARM/Thumb และ x86 โดยใช้ตาราง unwind (`.eh_frame_hdr`, `.ARM.exidx`) ช่วยยืนยัน

## When to use

- ตรวจไฟล์ `.exe`/`.dll`/`.so`/`.dylib`/`.dex` หรือแพ็กเกจ `.apk`/`.ipa`: โครงสร้าง, ฟังก์ชัน, สตริง, การเรียกใช้
- เทียบสองบิลด์ (เก่า/ใหม่) ว่าเพิ่ม/ลบ/ย้ายอะไร แล้วออกรายงาน
- ให้เครื่องมืออื่นเรียกผ่าน HTTP loopback (API + token)

ไม่ใช้เมื่อ: ต้องการรัน/ดีบักไบแนรี (static only), ไฟล์ `.text` ใหญ่เกิน 32 MB สำหรับ function/xref, หรือต้องการ disassemble Dalvik bytecode ทุก opcode (เวอร์ชันนี้สร้างกราฟจาก stream ของ `invoke` เท่านั้น)

## Usage

```powershell
$py = "projects\reversesuite\.venv\Scripts\python.exe"
$env:PYTHONPATH = "projects\reversesuite\src"

# Windows PE
& $py -m reversesuite.cli analyze fixtures\frozen\b.exe
& $py -m reversesuite.cli calls fixtures\frozen\b.exe --json
& $py -m reversesuite.cli calls fixtures\frozen\b.exe --valueflow --json   # interproc_resolved
& $py -m reversesuite.cli calls fixtures\frozen\vtable_demo.exe --valueflow --json  # vtables

# iOS: อ่าน .ipa ทั้งแพ็กเกจ (Mach-O + __cstring + ARM64 functions)
& $py -m reversesuite.cli analyze MyApp.ipa
& $py -m reversesuite.cli analyze MyApp.ipa --no-members      # เฉพาะสรุปแพ็กเกจ

# Android: .apk (classes.dex + lib/arm64-v8a/*.so)
& $py -m reversesuite.cli analyze app-release.apk        # manifest + dex + .so
& $py -m reversesuite.cli analyze app-release.apk --json # ดู permission/component findings
& $py -m reversesuite.cli analyze classes.dex --json          # มี dex_graph
& $py -m reversesuite.cli analyze classes.dex --all-methods   # เก็บ java.*/android.* ด้วย
& $py -m reversesuite.cli analyze lib/arm64-v8a/libnative.so

# ค้นหาในไฟล์ทุกชนิด (เร็วกว่าและไม่ต้องเปิด JSON ใหญ่) - ใช้ตัวนี้ก่อนเมื่อรู้ว่าหาอะไร
& $py -m reversesuite.cli search app.apk "api.example.com"
& $py -m reversesuite.cli search app.apk --urls                          # ดึง URL ทั้งหมด, ใส่คำค้นเพิ่มเพื่อกรองได้
& $py -m reversesuite.cli search app.exe CreateFile --kind import        # PE: บอกฟังก์ชันที่เรียกใช้
& $py -m reversesuite.cli search app.ipa "AIza[0-9A-Za-z_-]{35}" --regex --limit 0 --json

& $py -m reversesuite.cli search app.apk Cipher.getInstance --kind method_ref   # Android: เมธอดไหนเรียก API นี้
& $py -m reversesuite.cli search app.ipa --kind signer --kind info --kind entitlement  # ผู้ลงนาม, Info.plist, สิทธิ์ (ไม่ต้องใส่คำค้น)
& $py -m reversesuite.cli search app.apk --kind library --limit 0   # ไลบรารี/SDK (โฆษณา ติดตาม แครช ฯลฯ) พร้อมหลักฐานและเวอร์ชัน
& $py -m reversesuite.cli search app.apk --kind check --limit 0     # การตั้งค่าความปลอดภัยที่ควรดู (debuggable, http, exported, ASLR ฯลฯ)

# diff + report (PE)
& $py -m reversesuite.cli diff fixtures\frozen\b.exe fixtures\frozen\a.exe --ignore-thunks
& $py -m reversesuite.cli report b.exe a.exe --format html --out out.html

# เทียบสองเวอร์ชันของแอป Android/iOS (หรือ .dex/.so/Mach-O): ผู้ลงนาม สิทธิ์ URL คลาส ไฟล์ ฯลฯ
& $py -m reversesuite.cli diff old.apk new.apk
& $py -m reversesuite.cli report old.ipa new.ipa --format html --out app.html

# local API/UI: stderr พิมพ์ "PORT=<n> TOKEN=<token>" บรรทัดแรก
& $py -m reversesuite.cli serve --port 0
```

DEX call graph ใน JSON (`analyze ... --json`):

```json
{"dex_graph": {"nodes": [{"id": 0, "label": "com.demo.App.run", "class": "com.demo.App", "framework": false}],
               "edges": [{"caller": 0, "callee": 1, "kind": "virtual"}],
               "stats": {"methods": 2, "edges": 1, "scanned": 2, "with_code": 2,
                         "hidden_framework": 1, "decode_errors": 0}}}
```

เรียกจาก API: `POST /analyze`, `/search`, `/diff`, `/report` พร้อม header `Authorization: Bearer <token>`; รับ `path`, URL หรือ `upload_id` (`POST /upload`)
- `diff` ของแอปมือถือเทียบรายการ ไม่ใช่กราฟ: JSON มี `mode: "inventory"`, `groups[].added/removed/changed/counts` (CLI ครบ, API ตัดรายการละ 500 แต่ `counts` นับครบ); ไม่บอกว่าโค้ดในเมธอดชื่อเดิมเปลี่ยนไหม และชื่อที่ถูก obfuscate ใหม่จะขึ้นเป็นเพิ่ม+ลบ
- `--kind library`: หลักฐานอยู่ใน `detail`; เจอ = มีโค้ดในไฟล์ ไม่ใช่แอปใช้จริง; โค้ดที่ถูก obfuscate (diagnostic `libraries.renamed`) และ Swift ที่ link แบบ static อาจไม่เจอ
- `--kind check`: อ่านเฉพาะการตั้งค่าที่ประกาศไว้ ไม่ใช่หลักฐานว่ามีช่องโหว่ และไม่มีรายการไม่ได้แปลว่าปลอดภัย; ไม่ค้นหาคีย์หรือรหัสผ่าน
- `POST /search`: `{"path"|"upload_id", "query", "kinds": [], "urls": false, "limit": 200}` (ไม่รองรับ regex; limit สูงสุด 2000, `total`/`distinct` นับครบ)
- ผลของไฟล์ที่ไม่ใช่ PE มี `counts` (จำนวน finding ต่อ kind ก่อนตัดด้วย `findings_limit`)
- `{"dex_all_methods": true}` เก็บ `java.*`/`android.*` ในกราฟ DEX
- `api.serve(upload_parent=...)` ย้ายโฟลเดอร์ upload/download ไปที่อื่น (จำเป็นเมื่อ antivirus บล็อกการอ่าน PE ใน `%TEMP%`)
- URL input: โฟลเดอร์ temp ถูกลบใน `finally` ทุกครั้ง (แก้ใน 0.6.0)
UI รับไฟล์ `.apk`/`.ipa`/`.so`/`.dex` เพิ่มจาก `.exe`/`.dll` แล้ว (ตรวจ magic bytes ไม่ใช่แค่นามสกุล)

## Call-graph depth (0.6.0)

- `--valueflow` resolves indirect calls through register copies, stack spills and IAT
  loads (`interproc_resolved` in the JSON). On b.exe 17 unresolved sites drop to 14.
- The same pass inventories vtables: read-only arrays of code pointers plus the RTTI
  typeinfo pointer at [-1]. `calls --valueflow --json` returns
  `vtables: [{address, name, slots}]`, and `to_findings()` emits one
  `pe.callgraph.vtable` finding per table.
- `analyze --dispatch` (or dex_dispatch=true) adds an edge from every
  invoke-virtual/invoke-interface to each in-dex implementation found by walking
  superclasses. Slow on big dex files; off by default.
- Still unresolved by design: virtual calls through an object pointer (needs points-to)
  and pointers returned by other functions.

## Verification

```powershell
& $py -m unittest discover -s tests -t tests
# expected: OK (329 tests, 2 skipped เมื่อไม่มี objdump/gcc ที่ pin ไว้)
& $py tests\e2e_ui.py    # opt-in: needs playwright + chromium
& $py skills\validate_skills.py
# expected: ผ่านทุก skill (name/description/หัวข้อครบ)
& $py fixtures\gen_multi.py
# regenerates fixtures/multi/{arm64_demo.so,ios_demo,classes.dex,demo.apk,demo.ipa}
```

## Limits

- ลายเซ็น (`signer`) อ่านจากไฟล์เท่านั้น **ไม่ได้ตรวจความถูกต้อง**; ไม่มี signer ไม่ได้แปลว่าไม่ได้เซ็น (ไฟล์ Windows จำนวนมากเซ็นผ่าน catalog); `identity.unreadable` = ข้อมูลส่วนนั้นเสียหาย
- ไม่ได้ค้นเนื้อหาไฟล์ใน `assets/` ของ APK และไฟล์ข้อมูลใน IPA (ค้นได้แค่ชื่อไฟล์)
- static only: ไม่รัน target; indirect call ที่ต้องใช้ dataflow ลึกยังไม่ resolve (M6.2/M6.3 deferred)
- เพดาน 32 MB ของ `.text` สำหรับ function discovery/xref (ไฟล์ใหญ่ขึ้นไปจะได้ diagnostic)
- Dalvik bytecode: อ่าน classes/methods/strings + สร้าง call graph จาก `invoke-*`; opcode อื่นไม่ถูก disassemble และ dynamic dispatch ยังชี้ที่ declared method
- FairPlay-encrypted iOS binaries (`cryptid != 0`) ให้ผลเป็น ciphertext; ต้องถอดรหัสก่อน
- รายการที่ถูกตัดตามเพดานจะมี diagnostic `findings.truncated` (`kind`, `shown`, `total`): class/method 65,536 และ string 200,000 ต่อ dex, string 50,000 ต่อไฟล์ Mach-O/ELF (เก็บ section ที่เป็นข้อความจริง เช่น `__cstring`, `.rodata` ก่อน), symbol 2,000
- `search`: ไม่สนตัวพิมพ์ใหญ่เล็ก (`--case-sensitive` ถ้าต้องการ), แสดง 100 รายการแรก (`--limit 0` = ทั้งหมด) แต่ยอดรวมนับครบเสมอ; `--kind` ใส่ซ้ำได้: string, import, export, symbol, class, method, method_ref (API ที่โค้ด dex เรียก), field, permission, component, package, resource (ข้อความใน `resources.arsc` และ XML ของ APK เป็น `ชื่อ=ข้อความ`), signer, info, entitlement, section, file. จุดที่ใช้งาน: `sites`/`functions` มีใน PE x86/x64 และ ARM64 (iOS, `.so`), `users` คือชื่อเมธอดใน dex (สูงสุด 100 ชื่อ, `user_count` นับครบ). ช่องว่าง = ไม่พบการใช้โดยตรง ไม่ใช่ "ไม่ถูกใช้" (ไม่ตามตารางข้อมูล, reflection, GOT ของ `.so`). ไม่พบ = exit 0 และ `matches 0`; อ่าน diagnostic ก่อนสรุปว่าไม่มี
- diagnostic ของ PE ที่ต้องอ่านก่อนสรุปผล: `pe.packed` (ถูกบีบอัด ต้องแตกก่อน, status degraded, exit 2), `pe.dotnet.il` (.NET ไม่ได้วิเคราะห์ IL), `pe.code.missing` (ไม่มีโค้ด), `pe.code.partial` (มี section โค้ดอื่นที่ไม่ได้วิเคราะห์), `pe.graph.unsupported_arch`, `pe.valueflow.unsupported_arch` (`--valueflow` ใช้ได้เฉพาะ x64)
- `analyze --json` ของ APK ใหญ่อาจเกิน 100 MB: เขียนลงไฟล์แล้วค้น หรือใช้ `--no-members` ถ้าต้องการแค่ manifest
- string ที่อยู่ก่อน `.text` (ปกติของ `.so`) อ้างตำแหน่งเป็น file offset (`space: "file"`) แทน `va`
- `.so` แบบ ARM 32 บิตใช้โหมดเดียวต่อไฟล์ (Thumb หรือ ARM ตามเสียงข้างมาก) ไฟล์ที่ผสมสองโหมดอาจได้ฟังก์ชันไม่ครบ
- URL: จำกัด 256 MB, timeout 30 s, บล็อก private/link-local (ยกเว้น loopback)
- rate limit 60 req/min ต่อ client
- runtime ไม่พึ่ง lief/androguard (stdlib only) เพื่อคุมขนาดตัวติดตั้ง; lief ใช้เฉพาะตอนสร้าง fixture/ตรวจสอบ
