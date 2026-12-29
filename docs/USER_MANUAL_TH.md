# คู่มือการใช้งาน ReverseSuite v0.3.0 (ฉบับภาษาไทย)

ReverseSuite คือเครื่องมือวิเคราะห์ไฟล์โปรแกรมแบบ **Universal Static Analysis** ที่สแกนหา **ฟังก์ชัน (Functions)**, **ข้อความ (Strings)**, **กราฟการเรียกใช้ฟังก์ชัน (Call Graph)** และ**เปรียบเทียบไฟล์ (Diff)** — ไม่รันไฟล์เป้าหมายเลย (static only)

## รองรับไฟล์อะไรบ้าง (v0.3.0)

| ตระกูลไฟล์ | นามสกุล | สิ่งที่วิเคราะห์ได้ |
| --- | --- | --- |
| Windows PE | `.exe` `.dll` `.sys` | section, import/export, strings + xref, ฟังก์ชัน, call graph, diff, report ใช้ได้กับ x86 และ x64 ส่วน ARM64 ได้เฉพาะฟังก์ชันกับ strings; ไฟล์ที่ถูกบีบอัดและ .NET จะมี diagnostic แจ้ง และไม่วิเคราะห์โค้ด |
| iOS Mach-O | `.ipa` หรือไฟล์ Mach-O | แตก ipa อัตโนมัติ, framework, dylib และส่วนขยาย (`.appex`) ที่ฝังมา, ไฟล์ fat, ตารางฟังก์ชัน `LC_FUNCTION_STARTS`, `__TEXT,__text`, `__cstring`, symbol, ARM64 prologue, ตรวจ `cryptid` (FairPlay) |
| Android APK | `.apk` | ตรวจ manifest, ทุก `classes*.dex`, ทุก `lib/<abi>/*.so` |
| Dalvik DEX | `.dex` | classes, methods, fields, ตาราง string (ยังไม่ disassemble bytecode) |
| ELF | `.so`, ไฟล์ Linux | x86 / x86-64 / ARM / AArch64: section, dynsym, import, ฟังก์ชัน ARM64, ARM/Thumb และ x86 (ยืนยันด้วยตาราง unwind) |

> การตรวจจับประเภทไฟล์ดูจาก magic bytes จริง ไม่ได้ดูแค่นามสกุล — เปลี่ยนนามสกุลก็ยังวิเคราะห์ถูก

---

## 🛠️ ส่วนที่ 1: การติดตั้ง (Installation)

1. **ถอนตัวเก่า (ถ้ามี)** — Settings → Apps → Installed apps → ค้นหา `ReverseSuite` → Uninstall
2. **ติดตั้งตัวใหม่** — ดับเบิ้ลคลิก `ReverseSuite_0.7.1_x64_en-US.msi` (อยู่ในโฟลเดอร์แพ็กเกจแจกจ่าย)
3. **เปิดโปรแกรม** — กด Start → พิมพ์ `ReverseSuite` → เปิดแอป

> ถ้า Windows SmartScreen เตือน ให้กด **More info** → **Run anyway** (ไฟล์ยังไม่ได้ซื้อ certificate จาก CA)

---

## 🖥️ ส่วนที่ 2: ภาพรวมหน้าจอ (UI Overview)

หน้าจอแบ่งเป็น 5 ส่วน

| ส่วน | หน้าที่ |
| --- | --- |
| **Status Bar** (มุมซ้ายบน) | 🟢 `connected` = หลังบ้านทำงานปกติ · 🔴 `checking...` / `token required` = หลังบ้านมีปัญหา (ดูหัวข้อ 7) |
| **Analyze** | วิเคราะห์ไฟล์เดี่ยว |
| **Search** | ค้นหาข้อความ, API, ชื่อ หรือ URL ในไฟล์ที่เลือกไว้ในช่อง Analyze |
| **Diff & Report** | เปรียบเทียบ 2 ไฟล์ + สร้างรายงาน |
| **Graph** | แสดงกราฟความเชื่อมโยงของฟังก์ชัน |

---

## 🔍 ส่วนที่ 3: Analyze (วิเคราะห์ไฟล์)

### วิธีนำไฟล์เข้า (3 วิธี)

1. **พิมพ์ Absolute Path** เช่น `D:\samples\b.exe` หรือ `D:\samples\app-release.apk` หรือ `D:\samples\MyApp.ipa`
2. **พิมพ์ URL** ที่ขึ้นต้นด้วย `http://` หรือ `https://` — ระบบจะดาวน์โหลดลง Temp แล้วลบทิ้งเมื่อวิเคราะห์เสร็จ
3. **ลากไฟล์มาวาง (Drag & Drop)** จาก Explorer ลงในช่อง หรือกด **browse…** เพื่อเลือกไฟล์

### อ่านผลลัพธ์

- `status` — สถานะ (`ok` = สำเร็จ)
- `size` — ขนาดไฟล์ (ไบต์)
- `findings` — จำนวนข้อมูลที่ตรวจพบทั้งหมด
- `diagnostics: findings.truncated` — รายการยาวเกินเพดานจึงถูกตัด ดูจำนวนที่หายได้ใน JSON
- `functions` — จำนวนฟังก์ชันที่ตรวจพบ
- `edges` — จำนวนเส้นเชื่อมการเรียกใช้ (แยก `imports` และ `indirect`)
- `about this file` — ใบรับรองผู้ลงนาม ข้อมูลเวอร์ชัน Info.plist และสิทธิ์พิเศษของ iOS โดยอ่านอย่างเดียว **ไม่ได้ตรวจว่าลายเซ็นถูกต้อง** และการไม่มีบรรทัด signer ไม่ได้แปลว่าไม่มีลายเซ็น เพราะ Windows เก็บลายเซ็นของไฟล์ระบบจำนวนมากไว้แยกต่างหาก
- `diagnostics` — ข้อผิดพลาด/คำเตือน (ถ้ามี)

> ไฟล์ที่มี `.text` ใหญ่กว่า 32 MB ระบบจะข้าม function discovery และ xref พร้อมแจ้ง diagnostic (`text_too_large_for_functions` / `text_too_large_for_xref`) — string extraction ยังทำงานปกติ

---

### Search (ค้นหาในไฟล์)

เลือกไฟล์ในช่อง Analyze (ไม่ต้องกด **analyze** ก่อน) พิมพ์คำที่ต้องการในช่อง **Search** แล้วกด Enter หรือ **search**

- รายการข้างช่องค้นหาใช้จำกัดขอบเขต เช่น *APIs it calls* (API ที่เรียก) หรือ *packaged file names* (ชื่อไฟล์ในแพ็กเกจ)
- **URLs only** แสดงเฉพาะ URL ถ้าไม่พิมพ์คำค้นจะแสดง URL ทั้งหมด
- *found in* คือไฟล์ย่อยและตำแหน่ง ส่วน *used by* คือโค้ดที่ใช้รายการนั้น: เมธอดใน dex ของ Android, ฟังก์ชันใน PE แบบ x86/x64 และใน ARM64 ของแอป iOS กับไฟล์ `.so`
- *used by* ว่าง แปลว่าไม่พบการใช้โดยตรง ไม่ได้แปลว่าไม่ถูกใช้ เพราะไม่ได้ตามตารางข้อมูล reflection หรือตำแหน่งที่คำนวณตอนทำงาน
- *app resources* คือข้อความใน `resources.arsc` และไฟล์ XML ของแอป แสดงเป็น `ชื่อ=ข้อความ`
- แสดงสูงสุด 200 รายการ แต่ยอดรวมเหนือตารางนับครบเสมอ
- อ่านคำเตือนก่อนสรุปว่า "ไม่มี" เพราะไฟล์ที่ถูกบีบอัดจะซ่อนข้อความไว้

### ค้นหาจากบรรทัดคำสั่ง

`search` ใช้หาข้อความในไฟล์ที่รองรับทุกชนิด โดยไม่ต้องสร้าง JSON ทั้งไฟล์:

```powershell
python -m reversesuite.cli search app.apk "api.example.com"
python -m reversesuite.cli search app.apk --urls
python -m reversesuite.cli search app.exe CreateFile --kind import
python -m reversesuite.cli search app.ipa --kind signer --kind entitlement
python -m reversesuite.cli search app.apk --kind library --limit 0
python -m reversesuite.cli search app.apk --kind check --limit 0
```

ค้นได้ทั้งข้อความ, import, export, symbol, คลาส, เมธอด, ฟิลด์, สิทธิ์, component, resources ของ Android,
ผู้ลงนามและข้อมูลแอป (`--kind signer`, `info`, `entitlement`) และชื่อไฟล์ในแพ็กเกจ พร้อมบอกโค้ดที่ใช้รายการนั้น แสดงผล 100 รายการแรก (`--limit 0` = ทั้งหมด)
แต่ยอดรวมนับครบเสมอ

`--kind library` (ในหน้าจอเลือก **libraries and SDKs**) แสดงไลบรารีและ SDK ที่รู้จัก เช่น โฆษณา ระบบติดตาม
รายงานแครช และเครือข่าย พร้อมหลักฐาน และเวอร์ชันถ้าไฟล์ระบุไว้ "Not identified" คือโค้ดของคนอื่นที่โปรแกรมยังไม่รู้จักชื่อ
"Declared dependency" คือรายการที่แพ็กเกจแจ้งเอง การเจอแปลว่ามีโค้ดอยู่ในไฟล์ ไม่ได้แปลว่าแอปใช้งานจริง
แอปที่ถูกเปลี่ยนชื่อโค้ด (obfuscate) และไลบรารี Swift ที่รวมอยู่ในตัวแอปหลักอาจตรวจไม่เจอ

`--kind check` (ในหน้าจอเลือก **security settings to review**) แสดงการตั้งค่าที่ควรตรวจดู: เปิดให้ debug หรือสำรองข้อมูล,
อนุญาต `http://` ที่ไม่เข้ารหัส, component และ URL scheme ที่แอปอื่นเรียกได้, ลายเซ็นแบบ debug หรือแบบเก่า,
ไม่มีการป้องกันหน่วยความจำ (ASLR, DEP, โค้ดที่เขียนทับได้) และส่วนโค้ดที่ดูเหมือนถูกบีบอัดหรือเข้ารหัส
หลายรายการเป็นเรื่องปกติ เช่น หน้าจอรับการแชร์ต้องเปิดให้แอปอื่นเรียก รายการนี้คือจุดที่ควรดู ไม่ใช่หลักฐานว่ามีช่องโหว่
และถ้าไม่มีรายการเลยก็ไม่ได้แปลว่าไฟล์ปลอดภัย คำสั่งนี้ไม่ค้นหาคีย์หรือรหัสผ่านในโค้ด

## ⚖️ ส่วนที่ 4: Diff & Report (เปรียบเทียบไฟล์)

### วิธีใช้งาน

1. **Left binary path** — ไฟล์เวอร์ชันที่ 1 (พิมพ์ path, URL หรือกด browse)
2. **Right binary path** — ไฟล์เวอร์ชันที่ 2
3. **ignore thunks** — แนะนำให้ติ๊กเมื่อเทียบไฟล์ที่คอมไพล์ด้วย MSVC (Visual Studio) เพราะจะซ่อน thunk ของ linker ที่ทำให้ผลรก
4. กด **run diff**

### อ่านผลลัพธ์

- `nodes +X -Y ~Z` — ฟังก์ชันที่เพิ่ม (+) / ลบ (-) / ย้ายตำแหน่ง (~)
- `edges +X -Y =Z` — เส้นเชื่อมที่เพิ่ม / ลบ / เหมือนเดิม

### เทียบสองเวอร์ชันของแอป Android / iOS

ใช้ปุ่มเดียวกันกับ `.apk`, `.ipa`, `.dex`, `.so` หรือ Mach-O (ต้องเป็นไฟล์ชนิดเดียวกันทั้งสองข้าง)
จะได้รายการที่เพิ่ม / ลบ / เปลี่ยน: ข้อมูลแอป, ผู้ลงนาม, สิทธิ์, component, entitlement, URL, ไฟล์ในแพ็กเกจ,
API ที่เรียก, คลาส, เมธอด, resources และข้อความ หน้าจอแสดงรายการละไม่เกิน 100 (คำสั่ง `diff --json` ได้ครบ)

เป็นการเทียบชื่อและเนื้อหา ไม่ใช่โค้ด: เมธอดที่ชื่อเดิมแต่ทำงานต่างไปจะไม่ขึ้นในรายการ (เห็นแค่ไฟล์ `.dex` เปลี่ยน)
และชื่อที่ถูก obfuscate ใหม่จะขึ้นทั้งเพิ่มและลบ ถ้าผู้ลงนามหรือชื่อแพ็กเกจเปลี่ยน โปรแกรมจะเตือน

### ดาวน์โหลดรายงาน

กด **download report** → ได้ไฟล์ HTML (หรือ Markdown ถ้าเรียกผ่าน API) เก็บไว้ได้ทันที

---

## 🕸️ ส่วนที่ 5: Graph (กราฟแสดงผล)

| ปุ่ม | การทำงาน |
| --- | --- |
| `view call graph` | กราฟการเรียกใช้ของไฟล์ที่ Analyze ล่าสุด |
| `view diff graph` | กราฟความต่างหลัง Diff (เขียว = เพิ่ม, แดง = ลบ) |
| `export svg` | ดาวน์โหลดเป็น `.svg` (เวกเตอร์ ขยายไม่แตก) |
| `export png` | ดาวน์โหลดเป็น `.png` |
| `clear` | ล้างกราฟบนหน้าจอ |

### การโต้ตอบ

- **ลาก (Drag)** — คลิกที่ Node (วงกลม) แล้วลากเพื่อจัดตำแหน่ง
- **ซูม (Zoom)** — หมุน Scroll Wheel
- **แพน (Pan)** — คลิกพื้นที่ว่างแล้วลาก

กราฟใช้ force-directed layout (ผลักกัน + ดึงตามเส้นเชื่อม) จึงไม่ทับกันเป็นลูกบอล; กราฟใหญ่จะจำกัดที่ 400 node แรกและแจ้งในสถานะ

---

## 🛡️ ส่วนที่ 6: ความปลอดภัย (Security Limits)

- **จำกัดการโหลด URL (SSRF guard)** — บล็อกเป้าหมายที่เป็น private / link-local / reserved address เช่น `10.x.x.x`, `192.168.x.x`, `169.254.x.x`; อนุญาต loopback (`127.0.0.1`) เพื่อใช้กับไฟล์ทดสอบในเครื่อง (ถ้าต้องการอนุญาต private ทั้งหมด ต้องเปิด `--allow-private-urls` ที่ CLI)
- **เพดานไฟล์จาก URL** — ไม่เกิน **256 MB**, timeout 30 วินาที และต้องเป็นไฟล์ PE จริง (ตรวจ magic `MZ`)
- **ลบไฟล์ชั่วคราว** — ไฟล์ที่ดาวน์โหลด/อัปโหลดจะถูกลบเมื่อจบโปรแกรม (`atexit`) และมีอายุ (TTL) 15 นาที; ถ้าโปรเซสถูก kill แบบ force ไฟล์อาจค้างใน `%TEMP%` (ลบเองได้)
- **Rate limit** — 60 คำขอ/นาที ต่อ client (เกินได้ `429 rate_limited`)
- **Token** — ส่งผ่าน header `Authorization: Bearer …` เท่านั้น (ไม่ผ่าน URL)

---

## 🚑 ส่วนที่ 7: แก้ไขปัญหาเบื้องต้น (Troubleshooting)

### เปิดแอปแล้วขึ้น `checking...` ตลอด (ไม่ขึ้น connected)
- สาเหตุ: กระบวนการหลังบ้าน (Python sidecar) ไม่ทำงาน
- วิธีแก้: ปิดแอปแล้วเปิดใหม่ 1 ครั้ง; ถ้ายังไม่หาย เปิดดู log ที่ `%LOCALAPPDATA%\ReverseSuite\desktop.log` แล้วส่งให้ผู้พัฒนา

### กด Analyze/Diff แล้วขึ้น `path rejected: it must be inside the allowed root folder`
- สาเหตุ: ใช้เวอร์ชันเก่า (≤ 0.2.0) ที่ยังล็อกสิทธิ์การอ่านไฟล์ หรือรัน backend ด้วย `--root`
- วิธีแก้: อัปเดตเป็น **0.2.1** ขึ้นไป (เวอร์ชันนี้รับ absolute path ทุกไดรฟ์และ URL)

### กราฟดูแน่น/อ่านไม่ออก
- สาเหตุ: จำนวน node หนาแน่น
- วิธีแก้: ซูมเข้าจุดที่สนใจ หรือกด **export svg** แล้วเปิดในโปรแกรมจัดการภาพ

### `429 rate_limited`
- สาเหตุ: เรียก API เกิน 60 ครั้งใน 1 นาที
- วิธีแก้: รอประมาณ 1 นาที หรือเพิ่ม `--rate-limit` ตอนเริ่ม backend

---

คู่มือฉบับนี้จัดทำสำหรับ **ReverseSuite v0.2.1** — สงวนลิขสิทธิ์การใช้งานส่วนบุคคล (Proprietary License)

## ถอนการติดตั้งแบบลบข้อมูลผู้ใช้

ตัวติดตั้ง MSI จะเก็บ `%LOCALAPPDATA%\ReverseSuite` และ `%LOCALAPPDATA%\com.reversesuite.desktop` ไว้ สคริปต์ที่ให้มาช่วยลบให้:

```powershell
powershell -ExecutionPolicy Bypass -File uninstall-clean.ps1            # ลบทั้งหมด
powershell -ExecutionPolicy Bypass -File uninstall-clean.ps1 -KeepUserData # เก็บข้อมูลผู้ใช้
```
