# ReverseSuite v0.7.1 - Release Notes

Released: 2026-12-30

Bug-fix release. No CLI or API changes.

## Fixed

- **Closing the desktop app no longer leaves files in `%TEMP%`.** Every close used to leave about 26 MB (`_MEI*`) and the folder with uploaded files (`reversesuite-up-*`). The backend now deletes both and then exits.

Folders left by earlier versions are not removed automatically. With ReverseSuite closed, the `reversesuite-up-*` folders in `%TEMP%` can be deleted by hand. Other programs also use `_MEI*` folders.

Ending the backend from Task Manager, or a power loss, can still leave these folders behind.

## Verification

- Unit tests: **330/330 passing** (329 at 0.7.0)
