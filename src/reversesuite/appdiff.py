"""Compare two versions of an Android or iOS app (or two .dex, .so or Mach-O files).

PE files are compared by call graph (diff.py). Compilers move and rename mobile code
too much for that, so this compares what each version contains.
"""
from __future__ import annotations

import zipfile
from dataclasses import dataclass, field
from io import BytesIO
from typing import Dict, List, Set, Tuple

from . import analysis, formats, schema, search
from .strings import is_literal_section

# (kind, title) in report order: identity and access first, bulk text last.
GROUPS = (("about", "App information"), ("signer", "Signer"), ("permission", "Permissions"),
          ("component", "Components"), ("check", "Security settings to review"), ("entitlement", "Entitlements"), ("library", "Libraries and SDKs"), ("url", "URLs"),
          ("file", "Packaged files"), ("api", "APIs called"), ("class", "Classes"),
          ("method", "Methods (in classes both versions have)"), ("symbol", "Symbols and exports"),
          ("resource", "Resources"), ("string", "Text strings"))
KINDS = ("string", "resource", "import", "export", "symbol", "class", "method", "method_ref",
         "signer", "info", "entitlement", "library", "check")
ABOUT = ("package_name", "package_version", "min_sdk", "manifest_flag")


@dataclass
class Group:
    kind: str
    title: str
    added: List[str] = field(default_factory=list)
    removed: List[str] = field(default_factory=list)
    changed: List[Tuple[str, str, str]] = field(default_factory=list)  # name, left, right
    unchanged: int = 0

    def as_dict(self, limit: int = 0) -> dict:
        cut = limit or None
        return {"kind": self.kind, "title": self.title, "added": self.added[:cut], "removed": self.removed[:cut],
                "changed": [{"name": n, "left": a, "right": b} for n, a, b in self.changed[:cut]],
                "counts": {"added": len(self.added), "removed": len(self.removed),
                           "changed": len(self.changed), "unchanged": self.unchanged}}


@dataclass
class AppDiff:
    format: str
    status: str = "ok"
    identical: bool = False
    groups: List[Group] = field(default_factory=list)
    diagnostics: List[schema.Diagnostic] = field(default_factory=list)

    def as_dict(self, limit: int = 0) -> dict:
        """limit cuts each list; the counts are always complete."""
        return {"mode": "inventory", "format": self.format, "status": self.status, "identical": self.identical,
                "groups": [group.as_dict(limit) for group in self.groups],
                "diagnostics": [diag.canonical() for diag in self.diagnostics]}


@dataclass
class Inventory:
    # kind -> name -> values; kinds without values map each name to an empty set
    items: Dict[str, Dict[str, Set[str]]] = field(default_factory=lambda: {kind: {} for kind, _title in GROUPS})
    status: str = "ok"
    diagnostics: List[schema.Diagnostic] = field(default_factory=list)

    def add(self, kind: str, name: str, value: str = "") -> None:
        values = self.items[kind].setdefault(name, set())
        if value:
            values.add(value)


def supported(fmt: str) -> bool:
    return fmt not in (formats.FORMAT_PE, formats.FORMAT_UNKNOWN)


def inventory(data: bytes, filename: str, fmt: str) -> Inventory:
    out = Inventory()
    found = search.search(data, lambda value: True, filename, KINDS, xrefs=False)
    out.status, out.diagnostics = found.status, found.diagnostics
    if found.status == "failed":
        return out
    for item in found.libraries:
        out.add("library", item.value, item.version)
    for hit in found.hits:
        if hit.kind == "library":
            continue
        if hit.kind == "check":
            out.add("check", hit.value, hit.detail)
            continue
        if hit.kind in ("info", "entitlement", "resource"):
            name, _, value = hit.value.partition("=")
            if hit.kind == "resource" and hit.member != "resources.arsc":
                name = "%s: %s" % (hit.member, name)
            out.add("about" if hit.kind == "info" else hit.kind, name, value or "(empty)")
        elif hit.kind == "string":
            # Runs of printable bytes outside literal sections are mostly machine code or tables.
            if not hit.section or is_literal_section(hit.section):
                out.add("string", hit.value)
        elif hit.kind == "signer":
            name, _, how = hit.value.rpartition("; ")
            out.add("signer", name or how, how)  # the same certificate may gain a signature scheme
        else:
            out.add({"import": "api", "method_ref": "api", "export": "symbol"}.get(hit.kind, hit.kind), hit.value)
        if hit.kind in ("string", "resource"):
            for url in search.urls(hit.value):
                if not url.endswith("://"):
                    out.add("url", url)
    if fmt in (formats.FORMAT_APK, formats.FORMAT_IPA):
        for item in analysis.analyze_bytes(data, filename, include_members=False).findings:
            if item.kind == "component_flag":
                name, _, state = item.value.rpartition(":")
                out.add("component", name, state)
            elif item.kind == "permission":
                out.add("permission", item.value)
            elif item.kind in ABOUT:
                pairs = item.value.split(";") if "=" in item.value else ["package=" + item.value]
                for pair in pairs:
                    name, _, value = pair.partition("=")
                    out.add("about", name, value)
        with zipfile.ZipFile(BytesIO(data)) as archive:
            for entry in archive.infolist():
                if not entry.is_dir():
                    out.add("file", entry.filename, "%d bytes, crc %08x" % (entry.file_size, entry.CRC))
    return out


def _compare(kind: str, title: str, left: Dict[str, Set[str]], right: Dict[str, Set[str]]) -> Group:
    group = Group(kind, title, sorted(right.keys() - left.keys()), sorted(left.keys() - right.keys()))
    for name in sorted(left.keys() & right.keys()):
        if left[name] == right[name]:
            group.unchanged += 1
        else:
            group.changed.append((name, " | ".join(sorted(left[name] - right[name])),
                                  " | ".join(sorted(right[name] - left[name]))))
    return group


def compare(left: bytes, right: bytes, left_name: str = "", right_name: str = "") -> AppDiff:
    """Raises ValueError when the two files are not the same kind of app file."""
    fmt, other = formats.detect(left, left_name), formats.detect(right, right_name)
    if fmt != other:
        raise ValueError("cannot compare %s with %s" % (fmt, other))
    if not supported(fmt):
        raise ValueError("not an Android, iOS, ELF or Mach-O file")
    out = AppDiff(fmt, identical=left == right)
    sides = [inventory(left, left_name, fmt), inventory(right, right_name, fmt)]
    for label, side in zip(("left", "right"), sides):
        out.diagnostics += [schema.Diagnostic(d.code, "%s: %s" % (label, d.message), d.severity, d.params)
                            for d in side.diagnostics]
    if "failed" in (sides[0].status, sides[1].status):
        out.status = "failed"
        return out
    if "degraded" in (sides[0].status, sides[1].status):
        out.status = "degraded"  # something unread on one side would look added or removed
    old, new = sides[0].items, sides[1].items
    shared = old["class"].keys() & new["class"].keys()
    for side in (old, new):  # methods of a new or deleted class add nothing to the class itself
        side["method"] = {name: value for name, value in side["method"].items() if name.rpartition(".")[0] in shared}
    out.groups = [_compare(kind, title, old[kind], new[kind]) for kind, title in GROUPS]
    for key in ("package", "CFBundleIdentifier"):
        if old["about"].get(key) != new["about"].get(key):
            out.diagnostics.append(schema.Diagnostic(
                "appdiff.different_app", "%s differs: these look like two different apps" % key, "warn", {}))
    if old["signer"].keys() != new["signer"].keys():
        out.diagnostics.append(schema.Diagnostic(
            "appdiff.signer_changed", "the signing certificates differ (they are read, not verified)", "warn", {}))
    return out
