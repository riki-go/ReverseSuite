# fixtures/mobile

ไฟล์เล็กที่คอมไพล์จาก `demo.rs` ด้วย rustc 1.98.1 (`#![no_core]`) และลิงก์ด้วย `rust-lld`
เพื่อให้ layout เหมือนไฟล์จริง (`.rodata` อยู่ก่อน `.text`, Thumb, prologue หลายคำสั่ง).
Never executed; used by `tests/test_mobile_regressions.py`.

| file | target | link |
|---|---|---|
| `libdemo64.so` | aarch64-linux-android | `rust-lld -flavor gnu -shared` |
| `libdemo32.so` | armv7-linux-androideabi (Thumb) | `rust-lld -flavor gnu -shared` |
| `Demo` | aarch64-apple-ios | `rust-lld -flavor darwin -arch arm64 -platform_version ios 15.0 17.0 -e _main` + `libSystem.tbd` |

Object: `RUSTC_BOOTSTRAP=1 rustc demo.rs --edition 2024 --crate-type lib --emit obj --target <target> -O -C panic=abort -C relocation-model=pic`
Known answers: functions `helper_a`, `helper_b`, `main`; string `https://demo.test/login`; import `puts`.
