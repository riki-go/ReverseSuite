"""Search the names and strings of any supported file.

Unlike `analyze`, nothing is cut by a findings cap and no code is swept unless a
match needs it, so a large package answers in seconds without a huge JSON file.
"""
from __future__ import annotations

import re
import zipfile
from dataclasses import dataclass, field, replace
from io import BytesIO
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from . import analysis, callgraph, checks, formats, identity, libraries, loader, pe_code, refs, schema, strings
from .formats import arsc, axml, container, dex

KINDS = ("string", "resource", "import", "export", "symbol", "class", "method", "method_ref", "field",
         "permission", "component", "library", "check", "package", "signer", "info", "entitlement", "section", "file")
MAX_USERS = 100  # listed per match in JSON; user_count is always complete
URL_RE = re.compile(r"\b(?:https?|wss?|ftp)://[^\s\"'<>]+", re.IGNORECASE)
Matcher = Callable[[str], bool]


@dataclass(frozen=True)
class Hit:
    kind: str
    value: str
    member: str = ""
    offset: Optional[int] = None
    space: str = "file"
    # Code addresses that use the string or import, and the functions they sit in
    # (x86/x64 PE and ARM64); in a dex, the methods that use it, by name.
    sites: Tuple[int, ...] = ()
    functions: Tuple[int, ...] = ()
    users: Tuple[str, ...] = ()
    section: str = ""  # of a string in a native or PE file
    detail: str = ""  # of a library or check: what it is based on

    def as_dict(self) -> dict:
        return {"kind": self.kind, "value": self.value, "member": self.member,
                "offset": self.offset, "space": self.space if self.offset is not None else None,
                "sites": list(self.sites), "functions": list(self.functions),
                "detail": self.detail, "users": list(self.users[:MAX_USERS]), "user_count": len(self.users or self.functions)}


@dataclass
class SearchResult:
    format: str
    status: str = "ok"
    hits: List[Hit] = field(default_factory=list)
    diagnostics: List[schema.Diagnostic] = field(default_factory=list)
    collector: libraries.Collector = field(default_factory=libraries.Collector, repr=False)
    checks: List[checks.Check] = field(default_factory=list)
    libraries: List[libraries.Library] = field(default_factory=list)  # when that kind was asked for

    def degrade(self, code: str, message: str, **params) -> None:
        self.status = "degraded"
        self.diagnostics.append(schema.Diagnostic(code, message, "warn", params))


def matcher(query: str, regex: bool = False, case_sensitive: bool = False) -> Matcher:
    """Substring test by default; raises re.error for a bad pattern."""
    if regex:
        pattern = re.compile(query, 0 if case_sensitive else re.IGNORECASE)
        return lambda value: pattern.search(value) is not None
    if case_sensitive:
        return lambda value: query in value
    folded = query.casefold()
    return lambda value: folded in value.casefold()


def urls(value: str) -> List[str]:
    """URLs inside a string, without the punctuation of the sentence around them."""
    out = []
    for text in URL_RE.findall(value):
        text = text.rstrip(".,;:!")
        while text.endswith(")") and text.count(")") > text.count("("):
            text = text[:-1].rstrip(".,;:!")
        out.append(text)
    return out


def _string_hits(items: Iterable[strings.ExtractedString], member: str = "") -> List[Hit]:
    out = []
    for item in items:
        inside = item.address >= 0  # data before the code section has no normalised address
        out.append(Hit("string", item.value, member, item.address if inside else item.file_offset,
                       "va" if inside else "file", section=item.section))
    return out


def _facts(items: Iterable, member: str, wanted, match: Matcher) -> List[Hit]:
    """Signer, version and similar findings (or identity facts) as hits."""
    return [Hit(item.kind, item.value, member) for item in items
            if item.kind in ("signer", "info", "entitlement") and item.kind in wanted and match(item.value)]


def _check(out: SearchResult, member: str, read: Callable[[], List[checks.Check]]) -> None:
    try:
        out.checks += read()
    except (axml.AxmlError, *identity.DAMAGED) as exc:
        out.degrade("checks.unreadable", "%ssecurity settings could not be read: %s" % (
            "[%s] " % member if member else "", exc), member=member)


def _pe(data: bytes, wanted, match: Matcher, min_length: int, xrefs: bool, workers: int,
        out: SearchResult) -> None:
    parsed = loader.parse(data)
    out.diagnostics.extend(parsed.diagnostics)
    if parsed.status == "failed":
        out.status = "failed"
        return
    if parsed.status != "ok":
        out.status = parsed.status
    out.hits += _facts(parsed.findings, "", wanted, match)
    if "check" in wanted:
        _check(out, "", lambda: checks.of_pe(data, loader.sections(data)))
    if "section" in wanted:
        out.hits += [Hit("section", s.name, "", s.raw_ptr) for s in loader.sections(data) if match(s.name)]
    if "export" in wanted:
        out.hits += [Hit("export", name) for name in loader.export_names(data) if match(name)]
    names: Dict[str, Tuple[int, ...]] = {}
    if "import" in wanted:
        for item in loader.imports(data):
            label = "%s!%s" % (item.module, item.name)
            if match(label):
                names[label] = ()
    found = []
    if "string" in wanted or "library" in wanted:
        items = strings.extract(data, min_length)
        if "string" in wanted:
            found = [s for s in items if match(s.value)]
        if "library" in wanted:
            out.collector.add_strings((s.section, s.value) for s in items)
            for module in {item.module for item in loader.imports(data)}:
                out.collector.add_file(module)

    # What the file hides matters even without a match, so survey errors always show.
    code = pe_code.survey(data)
    out.diagnostics.extend(code.diagnostics)
    if code.degraded:
        out.status = "degraded"
    used: Dict[int, Tuple[int, ...]] = {}
    if xrefs and (names or found):
        out.diagnostics.extend(pe_code.graph_diagnostics(code))
        if code.graph_supported and found:
            if strings.xref_skip_reason(len(code.text)):
                out.diagnostics.append(schema.Diagnostic(
                    strings.XREF_SKIP_TEXT_TOO_LARGE, "xref pass skipped", "info",
                    {"text_bytes": len(code.text)}))
            else:
                used = strings.find_xrefs(code.text, found, workers=workers, arch=code.arch,
                                          delta=loader.va_delta(data))
        if code.graph_supported and names and code.functions:
            sites: Dict[str, List[int]] = {}
            for edge in callgraph.build(data, funcs=code.functions).edges:
                if edge.name in names:
                    sites.setdefault(edge.name, []).append(edge.site)
            names.update({name: tuple(sorted(at)) for name, at in sites.items()})
    starts = [fn.start for fn in code.functions]
    out.hits += [Hit("import", name, sites=at, functions=refs.owners(starts, at)) for name, at in names.items()]
    for hit, item in zip(_string_hits(found), found):
        at = used.get(item.address, ())
        out.hits.append(replace(hit, sites=at, functions=refs.owners(starts, at)))


def _dex(data: bytes, member: str, wanted, match: Matcher, min_length: int, xrefs: bool = True,
         collector: Optional[libraries.Collector] = None) -> List[Hit]:
    inv = dex.parse(data)
    if collector:
        collector.classes.update(inv.classes)
    names = inv.method_names
    found = [(i, offset, value) for i, (offset, value) in enumerate(inv.strings)
             if "string" in wanted and len(value) >= min_length and match(value)]
    # method_ids also lists what the code only calls, e.g. javax.crypto.Cipher.getInstance.
    declared = {names[i] for items in inv.class_methods.values() for i in items if i < len(names)}
    methods: Dict[str, Dict[str, List[int]]] = {"method": {}, "method_ref": {}}
    for i, name in enumerate(names):
        kind = "method" if name in declared else "method_ref"
        if kind in wanted and match(name):
            methods[kind].setdefault(name, []).append(i)  # overloads share a name
    loads: Dict[int, List[int]] = {}
    calls: Dict[int, List[int]] = {}
    called = {i for group in methods.values() for ids in group.values() for i in ids}
    if xrefs and (found or called):
        loads, calls = refs.dex_users(data, inv.code_offsets, {i for i, _o, _v in found}, called)

    def users(ids: Iterable[int]) -> Tuple[str, ...]:
        return tuple(sorted({names[i] for i in ids if i < len(names)}))

    hits = [Hit("string", value, member, offset, users=users(loads.get(i, ()))) for i, offset, value in found]
    if "class" in wanted:
        hits += [Hit("class", value, member) for value in dict.fromkeys(inv.classes) if match(value)]
    for kind, group in methods.items():
        hits += [Hit(kind, name, member, users=users(user for i in ids for user in calls.get(i, ())))
                 for name, ids in group.items()]
    if "field" in wanted:
        hits += [Hit("field", value, member) for value in dict.fromkeys(inv.fields) if match(value)]
    return hits


def _native(data: bytes, member: str, wanted, match: Matcher, min_length: int,
            out: SearchResult, xrefs: bool = True) -> List[Hit]:
    image = formats.load(data, member)
    label = "[%s] " % member if member else ""
    for code, message in image.diagnostics:
        out.degrade(code, label + message)
    encrypted = bool(int((image.metadata or {}).get("cryptid", 0) or 0))
    if encrypted:
        out.degrade("macho.encrypted", label + "code is FairPlay-encrypted; strings inside it are not readable")
    facts = identity.of_macho(data, image.signature)
    out.diagnostics.extend(replace(diag, message=label + diag.message) for diag in facts.diagnostics)
    hits = _facts(facts.items, member, wanted, match)
    if "check" in wanted:
        _check(out, member, lambda: checks.of_native(data, image, member) + checks.of_facts(
            (item.value for item in facts.items if item.kind == "entitlement"), member))
    follow = xrefs and image.arch == "arm64" and not encrypted
    starts = refs.function_starts(image) if follow else []
    if "section" in wanted:
        hits += [Hit("section", s.name, member, s.raw_ptr) for s in image.sections if match(s.name)]
    if "import" in wanted:
        names = [name for name in dict.fromkeys(image.imports) if match(name)]
        stubs = {addr: name for addr, name in image.import_stubs if name in set(names)} if follow and names else {}
        calls = refs.arm64_calls(image.code, image.code_va, stubs) if stubs else {}
        for name in names:
            at = tuple(calls.get(name, ()))
            hits.append(Hit("import", name, member, sites=at, functions=refs.owners(starts, at)))
    if "symbol" in wanted:
        hits += [Hit("symbol", name, member, addr if addr >= 0 else None, "va")
                 for addr, name in dict.fromkeys(image.symbols) if addr and match(name)]
    if "library" in wanted:
        out.collector.add_symbols((name for _addr, name in image.symbols), member)
    if "string" in wanted or "library" in wanted:
        items = strings.extract_from_image(image, data, min_length)
        if "library" in wanted and not encrypted:
            out.collector.add_strings(((s.section, s.value) for s in items), member)
        found = [s for s in items if match(s.value)] if "string" in wanted else []
        used = refs.arm64_string_users(image, data, items, {s.address for s in found}) if follow and found else {}
        for hit, item in zip(_string_hits(found, member), found):
            at = used.get(item.address, ())
            hits.append(replace(hit, sites=at, functions=refs.owners(starts, at)))
    return hits


def _resources(data: bytes, match: Matcher, out: SearchResult) -> None:
    """Text in resources.arsc, the manifest and the compiled XML files, as name=text."""
    with zipfile.ZipFile(BytesIO(data)) as archive:
        for item in archive.infolist():
            lower = item.filename.lower()
            table = lower == "resources.arsc"
            if not table and not (lower.endswith(".xml") and lower.startswith(("res/", "androidmanifest.xml"))):
                continue
            try:
                if item.file_size > analysis.MAX_MEMBER_ANALYSIS_BYTES:
                    raise ValueError("larger than the analysis cap")
                raw = archive.read(item)
                if not table and not axml.is_axml(raw):
                    continue  # plain XML under res/raw
                pairs = arsc.strings(raw) if table else arsc.xml_strings(raw)
            except (axml.AxmlError, *identity.DAMAGED) as exc:
                out.degrade("apk.resources.unparsed", "[%s] could not be read: %s" % (item.filename, exc),
                            member=item.filename)
                continue
            out.hits += [Hit("resource", text, item.filename)
                         for text in ("%s=%s" % pair for pair in pairs) if match(text)]


PACKAGE_KINDS = {"permission": "permission", "component": "component", "main_activity": "component",
                 "package": "package", "package_name": "package", "package_version": "package",
                 "min_sdk": "package", "manifest_flag": "package", "signer": "signer", "info": "info"}


def _package(data: bytes, filename: str, fmt: str, wanted, match: Matcher, min_length: int,
             out: SearchResult, xrefs: bool = True) -> None:
    # The summary pass also reports a bad archive, a missing dex and an unreadable manifest.
    summary = analysis.analyze_bytes(data, filename, include_members=False)
    out.diagnostics.extend(summary.diagnostics)
    out.status = summary.status
    if summary.status == "failed":
        return
    for item in summary.findings:
        kind = PACKAGE_KINDS.get(item.kind)
        if kind in wanted and match(item.value):
            out.hits.append(Hit(kind, item.value))
    if "resource" in wanted and fmt == formats.FORMAT_APK:
        _resources(data, match, out)
    if "file" in wanted:
        with zipfile.ZipFile(BytesIO(data)) as archive:
            out.hits += [Hit("file", name) for name in archive.namelist() if match(name)]
    parts = container.read_apk(data) if fmt == formats.FORMAT_APK else container.read_ipa(data)
    if "check" in wanted:
        values = {kind: [f.value for f in summary.findings if f.kind == kind] for kind in ("signer", "info")}
        _check(out, "", lambda: checks.of_apk(data, parts.manifest, values["signer"]) if fmt == formats.FORMAT_APK
               else checks.of_facts(values["info"]))
    if "library" in wanted:
        out.collector.packages = tuple(f.value for f in summary.findings if f.kind in ("package", "package_name"))
        for name in out.collector.add_package(data):
            out.diagnostics.append(schema.Diagnostic(
                "libraries.metadata.unread", "[%s] could not be read" % name, "info", {"member": name}))
    for kind, name, payload in analysis.package_members(fmt, parts):
        out.collector.add_file(name)
        if len(payload) > analysis.MAX_MEMBER_ANALYSIS_BYTES:
            out.degrade("package.member.too_large", "[%s] not searched: larger than the analysis cap" % name,
                        member=name, bytes=len(payload))
            continue
        try:
            out.hits += (_dex(payload, name, wanted, match, min_length, xrefs, out.collector) if kind == "dex"
                         else _native(payload, name, wanted, match, min_length, out, xrefs))
        except Exception as exc:  # one damaged member must not hide the others
            out.degrade("package.member.failed", "[%s] could not be parsed: %s" % (name, exc), member=name)


def search(data: bytes, match: Matcher, filename: str = "", kinds: Sequence[str] = (),
           min_length: int = strings.MIN_LENGTH, xrefs: bool = True, workers: int = 1) -> SearchResult:
    """Every match in the file, in a fixed order."""
    fmt = formats.detect(data, filename)
    wanted = frozenset(kinds or KINDS)
    out = SearchResult(fmt)
    try:
        if fmt == formats.FORMAT_PE:
            _pe(data, wanted, match, min_length, xrefs, workers, out)
        elif fmt in (formats.FORMAT_APK, formats.FORMAT_IPA):
            _package(data, filename, fmt, wanted, match, min_length, out, xrefs)
        elif fmt == formats.FORMAT_DEX:
            out.hits += _dex(data, "", wanted, match, min_length, xrefs, out.collector)
        elif fmt == formats.FORMAT_UNKNOWN:
            raise formats.FormatError("format.unknown", "not a supported file")
        else:
            out.hits += _native(data, "", wanted, match, min_length, out, xrefs)
    except (formats.FormatError, loader.LoadError) as exc:
        out.status = "failed"
        out.diagnostics.append(schema.Diagnostic(getattr(exc, "code", "format.parse_error"), str(exc)))
    listed: Dict[Tuple[str, str], int] = {}  # these two kinds keep their own order, by category
    if out.status != "failed":
        out.checks = checks.ordered(out.checks)
        out.hits += [Hit("check", item.value, item.member, detail=item.detail) for item in out.checks if match(item.value)]
        listed.update({("check", item.value): i for i, item in enumerate(out.checks)})
    if "library" in wanted and out.status != "failed":
        out.libraries = out.collector.result()
        out.hits += [Hit("library", item.value, detail=item.detail) for item in out.libraries if match(item.value)]
        if out.collector.renamed:
            out.diagnostics.append(schema.Diagnostic(
                "libraries.renamed", "most class names were shortened, so some libraries cannot be recognised", "info", {}))
    order = {kind: i for i, kind in enumerate(KINDS)}
    listed.update({("library", item.value): i for i, item in enumerate(out.libraries)})
    out.hits.sort(key=lambda h: (order[h.kind], listed.get((h.kind, h.value), 0), h.member,
                                 -1 if h.offset is None else h.offset, h.value))
    return out


def search_urls(data: bytes, match: Matcher, *args, **options) -> SearchResult:
    """Like search, but each match is one URL cut out of the text around it."""
    found = search(data, lambda value: any(map(match, urls(value))), *args, **options)
    found.hits = [replace(hit, value=url) for hit in found.hits for url in urls(hit.value) if match(url)]
    return found


def counts(hits: Iterable[Hit]) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for hit in hits:
        out[hit.kind] = out.get(hit.kind, 0) + 1
    return out


def grouped(hits: Iterable[Hit]) -> List[List[Hit]]:
    """The same text often sits in every ABI or dex; one list per distinct (kind, value)."""
    groups: Dict[Tuple[str, str], List[Hit]] = {}
    for hit in hits:
        groups.setdefault((hit.kind, hit.value), []).append(hit)
    return list(groups.values())


def merged(group: List[Hit]) -> Hit:
    """The first hit of a group with the users of all of them: each dex has its own callers."""
    return replace(group[0], users=tuple(sorted({name for hit in group for name in hit.users})))
