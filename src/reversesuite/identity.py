"""Who made a file and what it says about itself: certificates, version data, Info.plist.

Certificates are read, not verified: a copied or broken signature still names its
owner here. No signature inside the file does not mean unsigned either - Windows
keeps the signatures of its own files in separate catalogs.
"""
from __future__ import annotations

import hashlib
import plistlib
import re
import struct
import zipfile
import zlib
from dataclasses import dataclass, field
from io import BytesIO
from typing import Callable, Dict, Iterator, List, Optional, Tuple

from . import loader, schema

MAX_DEPTH = 24
MAX_FACTS = 2000
MAX_VALUE = 2000
MAX_PLIST_BYTES = 8 * 1024 * 1024
DAMAGED = (zlib.error, EOFError, RuntimeError, struct.error, IndexError, ValueError, KeyError, OverflowError, RecursionError, AttributeError,
           zipfile.BadZipFile, loader.LoadError)


@dataclass(frozen=True)
class Fact:
    kind: str  # signer, info or entitlement
    value: str
    rule: str
    offset: int = 0

    def finding(self) -> schema.Finding:
        return schema.Finding(kind=self.kind, value=self.value, confidence_permille=1000, level="L0",
                              rule=self.rule,
                              evidence=[schema.Evidence(offset=self.offset, space="file", rule=self.rule)])


@dataclass
class Facts:
    items: List[Fact] = field(default_factory=list)
    diagnostics: List[schema.Diagnostic] = field(default_factory=list)

    def read(self, what: str, reader: Callable[[], List[Fact]]) -> None:
        """Damaged metadata is reported and never stops the analysis."""
        try:
            self.items += reader()[:MAX_FACTS]
        except DAMAGED as exc:
            self.diagnostics.append(schema.Diagnostic(
                "identity.unreadable", "%s could not be read" % what, "warn",
                {"what": what, "error": exc.__class__.__name__}))


# --- ASN.1 / X.509 -------------------------------------------------------------------

def _tlv(data: bytes, pos: int, depth: int = 0) -> Tuple[int, int, int, int]:
    """(tag, body start, body end, next element). Apple writes BER with indefinite lengths."""
    if depth > MAX_DEPTH:
        raise ValueError("nesting too deep")
    tag, first = data[pos], data[pos + 1]
    if tag & 0x1F == 0x1F:
        raise ValueError("long tag")
    body = pos + 2
    if first == 0x80:
        cursor = body
        while data[cursor:cursor + 2] != b"\0\0":
            cursor = _tlv(data, cursor, depth + 1)[3]
        return tag, body, cursor, cursor + 2
    size = first
    if first & 0x80:
        width = first & 0x7F
        if width > 4:
            raise ValueError("length too large")
        size = int.from_bytes(data[body:body + width], "big")
        body += width
    if body + size > len(data):
        raise ValueError("element runs past the end")
    return tag, body, body + size, body + size


def _children(data: bytes, start: int, end: int) -> List[Tuple[int, int, int, int, int]]:
    """(tag, body start, body end, element start, element end) of each element in a range."""
    out = []
    while start < end:
        tag, body, stop, following = _tlv(data, start)
        out.append((tag, body, stop, start, following))
        start = following
    return out


NAME_OIDS = {b"\x55\x04\x03": "CN", b"\x55\x04\x0a": "O", b"\x55\x04\x0b": "OU", b"\x55\x04\x06": "C"}


def _name(data: bytes, start: int, end: int) -> str:
    found: Dict[str, str] = {}
    for _tag, set_at, set_end, _s, _e in _children(data, start, end):
        for _tag2, pair_at, pair_end, _s2, _e2 in _children(data, set_at, set_end):
            oid, text = _children(data, pair_at, pair_end)[:2]
            label = NAME_OIDS.get(data[oid[1]:oid[2]])
            if label:
                encoding = {0x1E: "utf-16-be", 0x0C: "utf-8"}.get(text[0], "latin-1")
                found.setdefault(label, data[text[1]:text[2]].decode(encoding, "replace"))
    return ", ".join("%s=%s" % (label, found[label]) for label in ("CN", "O", "OU", "C") if label in found)


def _date(tag: int, raw: bytes) -> str:
    text = raw.decode("ascii", "replace")
    if tag == 0x17:  # UTCTime has two-digit years
        text = ("19" if text[:2] >= "50" else "20") + text
    return "%s-%s-%s" % (text[:4], text[4:6], text[6:8])


@dataclass(frozen=True)
class Certificate:
    subject: str
    issuer: str
    since: str
    until: str
    sha256: str
    key: bytes  # issuer name + serial number, how a signature refers to its certificate

    def text(self, how: str) -> str:
        issuer = "self-signed" if self.issuer == self.subject else "issuer: " + self.issuer
        return "%s; %s; valid %s to %s; sha256=%s; %s" % (
            self.subject or "(no name)", issuer, self.since, self.until, self.sha256, how)


def certificate(raw: bytes) -> Certificate:
    _tag, body, end, _next = _tlv(raw, 0)
    tbs = _children(raw, body, end)[0]
    parts = _children(raw, tbs[1], tbs[2])
    if parts[0][0] == 0xA0:  # explicit version
        parts = parts[1:]
    serial, _algorithm, issuer, validity, subject = parts[:5]
    since, until = _children(raw, validity[1], validity[2])[:2]
    return Certificate(_name(raw, subject[1], subject[2]), _name(raw, issuer[1], issuer[2]),
                       _date(since[0], raw[since[1]:since[2]]), _date(until[0], raw[until[1]:until[2]]),
                       hashlib.sha256(raw).hexdigest(),
                       raw[issuer[3]:issuer[4]] + raw[serial[3]:serial[4]])


def pkcs7_signers(blob: bytes) -> List[Certificate]:
    """Certificates that a PKCS#7/CMS SignedData names as its signers."""
    _tag, body, end, _next = _tlv(blob, 0)
    wrapper = _children(blob, body, end)[1]
    signed = _children(blob, wrapper[1], wrapper[2])[0]
    fields = _children(blob, signed[1], signed[2])
    certs = [certificate(blob[item[3]:item[4]]) for part in fields if part[0] == 0xA0
             for item in _children(blob, part[1], part[2]) if item[0] == 0x30]
    keys = set()
    for info in _children(blob, fields[-1][1], fields[-1][2]):
        who = _children(blob, info[1], info[2])[1]
        if who[0] == 0x30:
            issuer, serial = _children(blob, who[1], who[2])[:2]
            keys.add(blob[issuer[3]:issuer[4]] + blob[serial[3]:serial[4]])
    return [cert for cert in certs if cert.key in keys]


# --- Windows PE ----------------------------------------------------------------------

def _directory(data: bytes, index: int) -> Tuple[int, int]:
    return loader._data_dir(data, loader._u32(data, 0x3C), index)


def _authenticode(data: bytes) -> List[Fact]:
    at, size = _directory(data, 4)  # the only directory that holds a file offset
    out, end = [], min(at + size, len(data))
    if at and size and at >= len(data):
        raise ValueError("certificate table is outside the file")
    while at and at + 8 <= end:
        length, _revision, kind = struct.unpack_from("<IHH", data, at)
        if length < 8:
            break
        if kind == 2:
            out += [Fact("signer", cert.text("Authenticode"), "pe.signature.parse", at)
                    for cert in pkcs7_signers(data[at + 8:at + length])]
        at += (length + 7) & ~7
    return out


def _version_nodes(data: bytes, at: int, end: int, depth: int = 0) -> Iterator[Tuple[str, str, int]]:
    """(key, text, offset) of every string in a VS_VERSIONINFO tree."""
    while at + 6 <= end and depth < 5:
        length, value_length, is_text = struct.unpack_from("<HHH", data, at)
        if length < 6:
            return
        stop = min(at + length, end)
        cursor = at + 6
        while cursor + 2 <= stop and data[cursor:cursor + 2] != b"\0\0":
            cursor += 2
        key = data[at + 6:cursor].decode("utf-16-le", "replace")
        value = at + ((cursor + 2 - at + 3) & ~3)
        if depth == 3 and is_text:
            text = data[value:stop].decode("utf-16-le", "replace").split("\0")[0].strip()
            if text:
                yield key, text, at
        else:
            yield from _version_nodes(data, value + ((value_length + 3) & ~3), stop, depth + 1)
        at += (length + 3) & ~3


def _resource_entries(data: bytes, base: int, at: int) -> List[Tuple[int, int]]:
    named, numbered = struct.unpack_from("<HH", data, at + 12)
    return [struct.unpack_from("<II", data, at + 16 + i * 8) for i in range(min(named + numbered, 4096))]


def _version_info(data: bytes) -> List[Fact]:
    rva, size = _directory(data, 2)
    sections = loader.sections(data)
    base = loader._rva_to_off(sections, rva) if rva and size else None
    if base is None:
        return []
    out: Dict[str, Fact] = {}
    for kind, child in _resource_entries(data, base, base):
        if kind != 16 or not child >> 31:  # RT_VERSION
            continue
        for _name_id, names in _resource_entries(data, base, base + (child & 0x7FFFFFFF)):
            for _language, leaf in _resource_entries(data, base, base + (names & 0x7FFFFFFF)):
                where, length = struct.unpack_from("<II", data, base + leaf)
                off = loader._rva_to_off(sections, where)
                if off is None:
                    continue
                for key, text, at in _version_nodes(data, off, min(off + length, len(data))):
                    value = "%s=%s" % (key, text[:MAX_VALUE])
                    out.setdefault(value, Fact("info", value, "pe.version.parse", at))
    return list(out.values())


def _debug_path(data: bytes) -> List[Fact]:
    rva, size = _directory(data, 6)
    at = loader._rva_to_off(loader.sections(data), rva) if rva and size else None
    out = []
    for i in range(min(size // 28, 64) if at is not None else 0):
        kind, length, _address, raw = struct.unpack_from("<IIII", data, at + i * 28 + 12)
        if kind == 2 and data[raw:raw + 4] == b"RSDS":
            path = data[raw + 24:raw + length].split(b"\0")[0].decode("utf-8", "replace")
            if path:
                out.append(Fact("info", "PdbPath=" + path[:MAX_VALUE], "pe.debug.parse", raw))
    return out


def of_pe(data: bytes) -> Facts:
    facts = Facts()
    facts.read("version information", lambda: _version_info(data))
    facts.read("debug directory", lambda: _debug_path(data))
    facts.read("Authenticode signature", lambda: _authenticode(data))
    return facts


# --- Android -------------------------------------------------------------------------

APK_SCHEMES = {0x7109871A: "v2", 0xF05368C0: "v3", 0x1B93AD61: "v3.1"}


def _prefixed(data: bytes) -> List[bytes]:
    """A run of values, each behind its own 32-bit length."""
    out, at = [], 0
    while at + 4 <= len(data):
        size = struct.unpack_from("<I", data, at)[0]
        if at + 4 + size > len(data):
            raise ValueError("value runs past the end")
        out.append(data[at + 4:at + 4 + size])
        at += 4 + size
    return out


def _signing_block(data: bytes) -> Iterator[Tuple[str, bytes]]:
    """(scheme, certificate) from the APK Signing Block in front of the zip directory."""
    end = data.rfind(b"PK\x05\x06")
    directory = struct.unpack_from("<I", data, end + 16)[0] if end >= 0 else 0
    if directory < 32 or data[directory - 16:directory] != b"APK Sig Block 42":
        return
    size = struct.unpack_from("<Q", data, directory - 24)[0]
    at, stop = directory - size, directory - 24
    if at < 8:
        raise ValueError("signing block starts before the file")
    while at + 12 <= stop:
        length, scheme = struct.unpack_from("<QI", data, at)
        if length < 4 or at + 8 + length > stop:
            raise ValueError("signing block entry runs past the end")
        if scheme in APK_SCHEMES:
            for signer in _prefixed(_prefixed(data[at + 12:at + 8 + length])[0]):
                signed_data = _prefixed(signer[:4 + struct.unpack_from("<I", signer)[0]])[0]
                digests = struct.unpack_from("<I", signed_data)[0]
                rest = signed_data[4 + digests:]
                # The first certificate holds the signing key; others are its chain.
                yield APK_SCHEMES[scheme], _prefixed(rest[4:4 + struct.unpack_from("<I", rest)[0]])[0]
        at += 8 + length


def _apk_signers(data: bytes) -> List[Fact]:
    found: Dict[str, Tuple[Certificate, List[str]]] = {}

    def add(cert: Certificate, scheme: str) -> None:
        schemes = found.setdefault(cert.sha256, (cert, []))[1]
        if scheme not in schemes:
            schemes.append(scheme)

    with zipfile.ZipFile(BytesIO(data)) as archive:
        for item in archive.infolist():
            if re.fullmatch(r"META-INF/[^/]+\.(RSA|DSA|EC)", item.filename, re.I) and item.file_size < 1 << 20:
                for cert in pkcs7_signers(archive.read(item)):
                    add(cert, "v1")
    for scheme, raw in _signing_block(data):
        add(certificate(raw), scheme)
    return [Fact("signer", cert.text("APK signature " + "+".join(schemes)), "apk.signature.parse")
            for cert, schemes in found.values()]


def of_apk(data: bytes) -> Facts:
    facts = Facts()
    facts.read("APK signature", lambda: _apk_signers(data))
    return facts


# --- iOS -----------------------------------------------------------------------------

def _flatten(value: object, name: str = "", depth: int = 0) -> Iterator[Tuple[str, str]]:
    if isinstance(value, dict) and depth < MAX_DEPTH and value:
        for key in sorted(value, key=str):
            yield from _flatten(value[key], "%s.%s" % (name, key) if name else str(key), depth + 1)
    elif isinstance(value, list) and depth < MAX_DEPTH and any(isinstance(i, (dict, list)) for i in value):
        for i, item in enumerate(value):
            yield from _flatten(item, "%s[%d]" % (name, i), depth + 1)
    elif isinstance(value, list):
        yield name, ", ".join(map(str, value))
    elif isinstance(value, bytes):
        yield name, "(%d bytes)" % len(value)
    else:
        yield name, str(value).lower() if isinstance(value, bool) else str(value)


def _plist_facts(raw: bytes, kind: str, rule: str, offset: int = 0, prefix: str = "") -> List[Fact]:
    try:
        document = plistlib.loads(raw)
    except Exception as exc:  # expat and plistlib raise unrelated types
        raise ValueError("bad property list") from exc
    if not isinstance(document, dict):
        raise ValueError("property list is not a dictionary")
    return [Fact(kind, "%s%s=%s" % (prefix, name, text[:MAX_VALUE]), rule, offset)
            for name, text in _flatten(document) if name]


def of_ipa(data: bytes, app_dir: str, plugins: List[str]) -> Facts:
    """Info.plist of the app and of its extensions, as key=value lines."""
    facts = Facts()
    bundles = [app_dir] + sorted({name.rsplit("/", 1)[0] for name in plugins})
    with zipfile.ZipFile(BytesIO(data)) as archive:
        files = {item.filename.lower(): item for item in archive.infolist()}
        for bundle in bundles:
            item = files.get((bundle + "/Info.plist").lower())
            if item is None or not bundle:
                continue
            prefix = "" if bundle == app_dir else bundle.rsplit("/", 1)[-1] + ": "

            def read(item=item, prefix=prefix) -> List[Fact]:
                if item.file_size > MAX_PLIST_BYTES:
                    raise ValueError("Info.plist too large")
                return _plist_facts(archive.read(item), "info", "ipa.plist.parse", prefix=prefix)
            facts.read(item.filename, read)
    return facts


def _code_signature(data: bytes, base: int, size: int) -> List[Fact]:
    rule = "macho.signature.parse"
    magic, _length, count = struct.unpack_from(">III", data, base)
    if magic != 0xFADE0CC0:
        raise ValueError("not an embedded signature")
    out: List[Fact] = []
    signed_by: List[Fact] = []
    adhoc = False
    for i in range(min(count, 64)):
        slot, offset = struct.unpack_from(">II", data, base + 12 + i * 8)
        at = base + offset
        magic, length = struct.unpack_from(">II", data, at)
        if offset + length > size:
            raise ValueError("signature blob runs past the end")
        body = data[at + 8:at + length]
        if slot == 0 and magic == 0xFADE0C02:
            version, flags, _hashes, ident = struct.unpack_from(">IIII", data, at + 8)
            adhoc = bool(flags & 2)
            names = [("SigningIdentifier", ident)]
            if version >= 0x20200:
                names.append(("TeamIdentifier", struct.unpack_from(">I", data, at + 48)[0]))
            for label, where in names:
                text = data[at + where:at + length].split(b"\0")[0].decode("utf-8", "replace") if where else ""
                if text:
                    out.append(Fact("info", "%s=%s" % (label, text[:MAX_VALUE]), rule, at))
        elif slot == 5 and magic == 0xFADE7171:
            out += _plist_facts(body, "entitlement", rule, at)
        elif slot == 0x10000 and magic == 0xFADE0B01 and body:
            signed_by += [Fact("signer", cert.text("Apple code signature"), rule, at)
                          for cert in pkcs7_signers(body)]
    if adhoc and not signed_by:
        signed_by = [Fact("signer", "(ad-hoc: signed without a certificate)", rule, base)]
    return out + signed_by


def of_macho(data: bytes, signature: Tuple[int, int]) -> Facts:
    facts = Facts()
    if signature[1]:
        facts.read("code signature", lambda: _code_signature(data, *signature))
    return facts
