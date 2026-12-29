"""Security settings of a file that its developer or user may want to review.

Only declared settings and file layout are read. An entry is a reason to look, not proof
of a weakness, and an empty list does not mean that the file is safe.
"""
from __future__ import annotations

import math
import re
import struct
import zipfile
from collections import Counter
from dataclasses import dataclass
from io import BytesIO
from typing import Iterable, List, Tuple

from .formats import axml

NETWORK, ACCESS, CONFIG, SIGNING = "Network", "Open to other apps", "App settings", "Signing"
MEMORY, PACKED = "Memory protection", "Packed or encrypted"
ORDER = (CONFIG, NETWORK, ACCESS, SIGNING, MEMORY, PACKED)

MAX_ENTROPY_BYTES = 4 * 1024 * 1024
MIN_ENTROPY_BYTES = 4096
PACKED_ENTROPY = 7.2  # bits per byte; compiled code stays below 7
MAX_XML_BYTES = 1024 * 1024
CLEARTEXT_DEFAULT_OFF = 28  # target SDK from which Android blocks http:// unless told otherwise

PE_ASLR, PE_DEP = 0x0040, 0x0100
PE_IS_DLL, PE32_PLUS = 0x2000, 0x20B
SECTION_EXECUTE, SECTION_WRITE = 0x20000000, 0x80000000
MACHO_EXECUTE, MACHO_PIE, MACHO_STACK_EXEC = 2, 0x200000, 0x20000
ELF_STACK, ELF_LOAD = 0x6474E551, 1
_EXCEPTION = re.compile(r"NSAppTransportSecurity\.NSExceptionDomains\.(.+)\.NS\w*ExceptionAllowsInsecureHTTPLoads\Z")
_SCHEME = re.compile(r"CFBundleURLTypes\b.*\bCFBundleURLSchemes\b")


@dataclass(frozen=True)
class Check:
    category: str
    text: str
    detail: str = ""
    member: str = ""

    @property
    def value(self) -> str:
        return "%s: %s" % (self.category, self.text)


def ordered(items: Iterable[Check]) -> List[Check]:
    return sorted(dict.fromkeys(items), key=lambda c: (ORDER.index(c.category), c.text, c.member, c.detail))


def entropy(data: bytes) -> float:
    data = data[:MAX_ENTROPY_BYTES]
    return -sum(n / len(data) * math.log2(n / len(data)) for n in Counter(data).values()) if data else 0.0


def _packed(name: str, data: bytes, member: str) -> List[Check]:
    if len(data) < MIN_ENTROPY_BYTES:
        return []
    bits = entropy(data)
    return [Check(PACKED, "code section %s looks compressed or encrypted" % name,
                  "%.2f bits per byte; its code cannot be read as it is" % bits, member)] if bits > PACKED_ENTROPY else []


def network_config(data: bytes) -> List[str]:
    """Scopes for which a compiled network security config permits cleartext traffic."""
    out: List[str] = []
    with zipfile.ZipFile(BytesIO(data)) as archive:
        for item in archive.infolist():
            # Shrinkers rename the file, so it is recognised by its content.
            if not (item.filename.startswith("res/") and item.filename.endswith(".xml")) or item.file_size > MAX_XML_BYTES:
                continue
            raw = archive.read(item)
            word = "cleartextTrafficPermitted"
            if not axml.is_axml(raw) or not (word.encode() in raw or word.encode("utf-16le") in raw):
                continue
            for tag, attributes in axml.elements(raw):
                if tag in ("base-config", "domain-config") and axml.as_bool(attributes.get(word)):
                    out.append("every site" if tag == "base-config" else "some sites")
    return sorted(set(out))


def of_apk(data: bytes, manifest: bytes, signers: Iterable[str]) -> List[Check]:
    out: List[Check] = []
    if manifest:
        info = axml.parse(manifest)
        if info.debuggable:
            out.append(Check(CONFIG, "debugging is allowed", "android:debuggable=true"))
        if info.allow_backup is not False:
            out.append(Check(CONFIG, "app data may be included in backups", "android:allowBackup is %s" % (
                "true" if info.allow_backup else "not set, which allows it")))
        scopes = network_config(data)
        if scopes:
            out.append(Check(NETWORK, "unencrypted http:// is allowed", "network security config: " + ", ".join(scopes)))
        elif info.uses_cleartext:
            out.append(Check(NETWORK, "unencrypted http:// is allowed", "android:usesCleartextTraffic=true"))
        elif info.uses_cleartext is None and 0 < info.target_sdk < CLEARTEXT_DEFAULT_OFF:
            out.append(Check(NETWORK, "unencrypted http:// is allowed", "default for target SDK %d" % info.target_sdk))
        for part in info.components:
            # The launcher activity has to be open; one that asks for a permission is guarded.
            if (part.exported or part.exported_by_filter) and not part.permission and part.name != info.main_activity:
                out.append(Check(ACCESS, "%s %s" % (part.tag, part.name), "exported without a permission" + (
                    " (by its intent filter)" if part.exported_by_filter else "")))
    signers = list(signers)
    if any("CN=Android Debug" in text for text in signers):
        out.append(Check(SIGNING, "signed with a debug certificate", "CN=Android Debug"))
    if signers and all(text.endswith("APK signature v1") for text in signers):
        out.append(Check(SIGNING, "only the old signature scheme v1 is used", "v1 does not cover the whole file"))
    return out


def _yes(value: str) -> bool:
    return value.strip().lower() in ("true", "yes", "1")


def of_facts(items: Iterable[str], member: str = "") -> List[Check]:
    """From Info.plist and entitlement lines (name=value)."""
    out: List[Check] = []
    for item in items:
        name, _, value = item.partition("=")
        bundle, _, key = name.rpartition(": ")
        where = member or bundle
        if key == "NSAppTransportSecurity.NSAllowsArbitraryLoads" and _yes(value):
            out.append(Check(NETWORK, "unencrypted http:// is allowed", "NSAllowsArbitraryLoads=true", where))
        elif _EXCEPTION.match(key) and _yes(value):
            out.append(Check(NETWORK, "unencrypted http:// is allowed for %s" % _EXCEPTION.match(key).group(1),
                             "NSExceptionAllowsInsecureHTTPLoads=true", where))
        elif key == "UIFileSharingEnabled" and _yes(value):
            out.append(Check(CONFIG, "the Documents folder is visible to a connected computer", "UIFileSharingEnabled=true", where))
        elif key == "get-task-allow" and _yes(value):
            out.append(Check(CONFIG, "debugging is allowed", "get-task-allow=true", where))
        elif _SCHEME.search(key):
            out.append(Check(ACCESS, "URL scheme %s" % value, "other apps and web pages can open it", where))
    return out


def of_pe(data: bytes, sections: Iterable) -> List[Check]:
    out: List[Check] = []
    header = struct.unpack_from("<I", data, 0x3C)[0]
    flags = struct.unpack_from("<H", data, header + 24 + 70)[0]
    if not flags & PE_ASLR:
        out.append(Check(MEMORY, "always loads at the same address (no ASLR)", "DYNAMIC_BASE is not set"))
    dll = struct.unpack_from("<H", data, header + 22)[0] & PE_IS_DLL
    wide = struct.unpack_from("<H", data, header + 24)[0] == PE32_PLUS
    if not flags & PE_DEP and not dll and not wide:  # 64-bit programs always have it; a DLL follows its program
        out.append(Check(MEMORY, "data may run as code (no DEP)", "NX_COMPAT is not set"))
    for section in sections:
        if section.characteristics & SECTION_EXECUTE:
            if section.characteristics & SECTION_WRITE:
                out.append(Check(MEMORY, "section %s is both writable and executable" % section.name))
            out += _packed(section.name, data[section.raw_ptr:section.raw_ptr + section.raw_size], "")
    return out


def _elf(data: bytes, member: str) -> List[Check]:
    wide, order = data[4] == 2, "<" if data[5] == 1 else ">"
    table = struct.unpack_from(order + ("Q" if wide else "I"), data, 32 if wide else 28)[0]
    size, count = struct.unpack_from(order + "HH", data, 54 if wide else 42)
    out: List[Check] = []
    for i in range(count):
        at = table + i * size
        kind = struct.unpack_from(order + "I", data, at)[0]
        flags = struct.unpack_from(order + "I", data, at + (4 if wide else 24))[0]
        if kind == ELF_STACK and flags & 1:
            out.append(Check(MEMORY, "the stack is executable", "PT_GNU_STACK", member))
        elif kind == ELF_LOAD and flags & 3 == 3:
            out.append(Check(MEMORY, "a segment is both writable and executable", "PT_LOAD", member))
    return out


def of_native(data: bytes, image, member: str = "") -> List[Check]:
    out: List[Check] = []
    if data[:4] == b"\x7fELF":
        out += _elf(data, member)
    elif data[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
        kind, flags = struct.unpack_from("<I", data, 12)[0], struct.unpack_from("<I", data, 24)[0]
        if kind == MACHO_EXECUTE and not flags & MACHO_PIE:
            out.append(Check(MEMORY, "always loads at the same address (no ASLR)", "MH_PIE is not set", member))
        if flags & MACHO_STACK_EXEC:
            out.append(Check(MEMORY, "the stack is executable", "MH_ALLOW_STACK_EXECUTION", member))
    if int((image.metadata or {}).get("cryptid", 0) or 0):
        out.append(Check(PACKED, "code is encrypted by the App Store (FairPlay)", "cryptid is not 0", member))
    else:
        for section in image.sections:
            if section.executable:
                out += _packed(section.name, data[section.raw_ptr:section.raw_ptr + section.raw_size], member)
    return out
