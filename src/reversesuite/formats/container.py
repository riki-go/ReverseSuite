"""ZIP container handling for .apk and .ipa (stdlib zipfile)."""
from __future__ import annotations

import io
import plistlib
import zipfile
import zlib
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

MAX_MEMBERS = 20000
MAX_PLIST_BYTES = 1024 * 1024
BUNDLE_SUFFIXES = (".app", ".appex", ".framework")
MAX_MEMBER_BYTES = 256 * 1024 * 1024
MAX_TOTAL_BYTES = 1024 * 1024 * 1024


class ContainerError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def is_zip(data: bytes) -> bool:
    return len(data) >= 4 and data[:2] == b"PK" and data[2:4] in (b"\x03\x04", b"\x05\x06", b"\x07\x08")


@dataclass
class ApkParts:
    dex: List[Tuple[str, bytes]] = field(default_factory=list)
    libs: List[Tuple[str, str, bytes]] = field(default_factory=list)  # (abi, name, bytes)
    has_manifest: bool = False
    manifest: bytes = b""
    resources: int = 0
    skipped: List[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"dex": [name for name, _b in self.dex],
                "libs": [f"{abi}/{name}" for abi, name, _b in self.libs],
                "has_manifest": self.has_manifest, "resources": self.resources,
                "skipped": self.skipped[:20]}


@dataclass
class IpaParts:
    app_dir: str = ""
    binary_name: str = ""
    binary: bytes = b""
    frameworks: List[str] = field(default_factory=list)
    plugins: List[str] = field(default_factory=list)  # .appex and watch apps
    embedded: List[Tuple[str, bytes]] = field(default_factory=list)  # their binaries
    has_info_plist: bool = False
    skipped: List[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"app_dir": self.app_dir, "binary_name": self.binary_name,
                "binary_bytes": len(self.binary), "frameworks": self.frameworks[:20],
                "plugins": self.plugins[:20],
                "has_info_plist": self.has_info_plist, "skipped": self.skipped[:20]}


def _open(data: bytes) -> zipfile.ZipFile:
    try:
        return zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ContainerError("zip.invalid", f"invalid zip container: {exc}") from exc


def names(data: bytes) -> List[str]:
    with _open(data) as archive:
        return [info.filename for info in archive.infolist()]


def detect_kind(data: bytes, filename: str = "") -> str:
    """Return 'apk', 'ipa' or 'zip' using member names first, extension second."""
    try:
        members = names(data)
    except ContainerError:
        return "unknown"
    lowered = [m.lower() for m in members]
    if any(m.startswith("payload/") and ".app/" in m for m in lowered):
        return "ipa"
    if "androidmanifest.xml" in lowered or any(m.startswith("classes") and m.endswith(".dex") for m in lowered):
        return "apk"
    suffix = filename.lower().rsplit(".", 1)[-1] if "." in filename else ""
    if suffix in ("apk", "ipa"):
        return suffix
    return "zip"


def _read(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> Optional[bytes]:
    if info.file_size > MAX_MEMBER_BYTES:
        return None
    try:
        with archive.open(info) as handle:
            return handle.read(MAX_MEMBER_BYTES + 1)[:MAX_MEMBER_BYTES]
    except (zipfile.BadZipFile, zlib.error, EOFError, OSError, RuntimeError, ValueError) as exc:
        # damaged data, a password or a compression method that zipfile does not know
        raise ContainerError("zip.member.unreadable", "cannot unpack %s: %s" % (info.filename, exc)) from exc


def read_apk(data: bytes) -> ApkParts:
    parts = ApkParts()
    total = 0
    with _open(data) as archive:
        infos = [i for i in archive.infolist() if not i.is_dir()][:MAX_MEMBERS]
        for info in infos:
            name = info.filename
            lower = name.lower()
            payload = None
            if lower.startswith("classes") and lower.endswith(".dex"):
                payload = _read(archive, info)
                if payload:
                    parts.dex.append((name, payload))
            elif lower.startswith("lib/") and lower.endswith(".so"):
                segments = name.split("/")
                if len(segments) >= 3:
                    payload = _read(archive, info)
                    if payload:
                        parts.libs.append((segments[1], segments[-1], payload))
            elif lower == "androidmanifest.xml":
                parts.has_manifest = True
                payload = _read(archive, info)
                if payload:
                    parts.manifest = payload
            elif lower.startswith("res/"):
                parts.resources += 1
            if payload:
                total += len(payload)
                if total > MAX_TOTAL_BYTES:
                    parts.skipped.append("total_size_cap")
                    break
    parts.dex.sort(key=lambda item: item[0])
    parts.libs.sort(key=lambda item: (item[0], item[1]))
    return parts


def _executable(archive: zipfile.ZipFile, files: Dict[str, zipfile.ZipInfo], bundle: str) -> str:
    """Path of a bundle's binary: CFBundleExecutable, else the bundle's own name. '' if absent."""
    stem = bundle.rsplit("/", 1)[-1].rsplit(".", 1)[0]
    names = [stem]
    info = files.get(bundle + "/Info.plist")
    if info is not None and info.file_size <= MAX_PLIST_BYTES:
        try:
            declared = plistlib.loads(archive.read(info)).get("CFBundleExecutable")
        except Exception:  # noqa: BLE001 - untrusted plist: fall back to the bundle name
            declared = None
        if isinstance(declared, str) and declared:
            names.insert(0, declared)
    for name in names:
        if bundle + "/" + name in files:
            return bundle + "/" + name
    lowered = (bundle + "/" + stem).lower()
    return next((name for name in sorted(files) if name.lower() == lowered), "")


def _bundles(name: str) -> List[str]:
    """Every bundle folder on the path of a member, outermost first."""
    segments = name.split("/")
    return ["/".join(segments[:i + 1]) for i in range(1, len(segments) - 1)
            if segments[i].lower().endswith(BUNDLE_SUFFIXES)]


def read_ipa(data: bytes) -> IpaParts:
    parts = IpaParts()
    with _open(data) as archive:
        files: Dict[str, zipfile.ZipInfo] = {}
        for info in archive.infolist()[:MAX_MEMBERS]:
            segments = info.filename.split("/")
            if (not info.is_dir() and len(segments) >= 3 and segments[0].lower() == "payload"
                    and segments[1].lower().endswith(".app")):
                files[info.filename] = info
        if not files:
            return parts
        # App binary = Payload/<App>.app/<CFBundleExecutable>; everything in a nested
        # bundle (.framework, .appex, watch .app) belongs to that bundle instead.
        apps = sorted({"/".join(name.split("/")[:2]) for name in files})
        app = next((item for item in apps if _executable(archive, files, item)), apps[0])
        parts.has_info_plist = any(name.lower() == app.lower() + "/info.plist" for name in files)
        own = [name for name in files if _bundles(name) == [app]
               and not name.lower().endswith((".dylib", "/info.plist"))]
        main = _executable(archive, files, app)
        if not main and own:
            main = max(own, key=lambda name: files[name].file_size)
        if main:
            payload = _read(archive, files[main])
            if payload:
                parts.binary = payload
                parts.binary_name = main
                parts.app_dir = app
        nested = sorted({bundle for name in files for bundle in _bundles(name)[1:]})
        found = {name for name in files if name.lower().endswith(".dylib")}
        for bundle in nested:
            name = _executable(archive, files, bundle)
            if name:
                found.add(name)
            else:
                parts.skipped.append(bundle)  # resource-only bundle
        found.discard(main)
        total = len(parts.binary)
        for name in sorted(found):
            owner = _bundles(name)[-1].lower()
            is_library = name.lower().endswith(".dylib") or owner.endswith(".framework")
            (parts.frameworks if is_library else parts.plugins).append(name)
            info = files[name]
            if info.file_size > MAX_MEMBER_BYTES or total + info.file_size > MAX_TOTAL_BYTES:
                parts.skipped.append(name)
                continue
            payload = _read(archive, info)
            if payload:
                total += len(payload)
                parts.embedded.append((name, payload))
    return parts


def member_bytes(data: bytes, target: str) -> Optional[bytes]:
    with _open(data) as archive:
        for info in archive.infolist():
            if info.filename == target and not info.is_dir():
                return _read(archive, info)
    return None
