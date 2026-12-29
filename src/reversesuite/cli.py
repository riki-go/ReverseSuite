"""CLI: analyze a PE file and print canonical JSON (stdout only)."""
from __future__ import annotations

from dataclasses import replace

import argparse
import sys

import json
import os
import re

import hashlib
import shutil

from . import appdiff as appdiff_mod
from . import functions as functions_mod
from . import callgraph as callgraph_mod
from . import pe_code
from . import search as search_mod
from . import diff as diff_mod
from . import api as api_mod
from . import report as report_mod
from . import strings as strings_mod
from . import analysis as analysis_mod, cache as cache_mod, disasm, loader, schema, formats

EXIT_OK, EXIT_DEGRADED, EXIT_FAILED, EXIT_USAGE, EXIT_INTERNAL = 0, 2, 3, 4, 5


def _printable(text: str, width: int = 200) -> str:
    """One line that any console code page can show."""
    text = "".join(ch if ch.isprintable() else ch.encode("unicode_escape").decode("ascii") for ch in text)
    if len(text) > width:
        text = text[:width] + "..."
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    return text.encode(encoding, "backslashreplace").decode(encoding)


def _print_identity(findings, limit: int = 20) -> None:
    """Signer, version data and entitlements; certificates are read, not verified."""
    for kind in ("signer", "info", "entitlement"):
        values = list(dict.fromkeys(item.value for item in findings if item.kind == kind))
        for value in values[:limit]:
            print(_printable("%-11s %s" % (kind, value), 400))
        if len(values) > limit:
            print("%-11s ... %d more, use search --kind %s" % (kind, len(values) - limit, kind))


def _app_diff(args) -> int | None:
    """diff/report for Android and iOS files; None when the inputs are PE files or JSON graphs."""
    try:
        sides = []
        for path in (args.left, args.right):
            with open(path, "rb") as fh:
                sides.append(fh.read())
    except OSError:
        return None  # the call-graph path reports it
    if any(path.lower().endswith(".json") for path in (args.left, args.right)) or not any(
            appdiff_mod.supported(formats.detect(data, path)) for data, path in zip(sides, (args.left, args.right))):
        return None
    try:
        result = appdiff_mod.compare(sides[0], sides[1], args.left, args.right)
    except ValueError as exc:
        print(f"cannot compare: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except Exception as exc:  # never leak tracebacks to the user
        print(f"internal error: {exc.__class__.__name__}", file=sys.stderr)
        return EXIT_INTERNAL
    code = {"ok": EXIT_OK, "degraded": EXIT_DEGRADED, "failed": EXIT_FAILED}[result.status]
    if args.cmd == "report":
        document = report_mod.render_inventory(result, args.left, args.right, args.format)
        if not args.out:
            sys.stdout.buffer.write(document.encode("utf-8")) if hasattr(sys.stdout, "buffer") else sys.stdout.write(document)
            return code
        try:
            with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(document)
        except OSError as exc:
            print(f"cannot write report: {exc}", file=sys.stderr)
            return EXIT_USAGE
        sys.stdout.write(json.dumps({"out": args.out, "format": args.format,
                                     "bytes": len(document.encode("utf-8"))}) + chr(10))
        return code
    if args.json:
        sys.stdout.write(json.dumps(result.as_dict()) + chr(10))
        return code
    print("compare %s%s" % (result.format, "  identical files" if result.identical else ""))
    for group in result.groups:
        if not (group.added or group.removed or group.changed or group.unchanged):
            continue
        print("%-38s +%d -%d ~%d =%d" % (group.title, len(group.added), len(group.removed),
                                         len(group.changed), group.unchanged))
        for mark, items in (("+", group.added), ("-", group.removed),
                            ("~", ["%s: %s -> %s" % row for row in group.changed])):
            for item in items[:5]:
                print(_printable("  %s %s" % (mark, item), 300))
            if len(items) > 5:
                print("  %s ... %d more, use --json or report" % (mark, len(items) - 5))
    for diag in result.diagnostics:
        print(_printable("diag    %s: %s" % (diag.code, diag.message)))
    return code


def _search(args) -> int:
    if not (args.query or args.urls or args.kind):
        print("search requires a query, --urls or --kind", file=sys.stderr)
        return EXIT_USAGE
    if args.min_length < 1 or args.limit < 0:
        print("--min-length must be >= 1 and --limit >= 0", file=sys.stderr)
        return EXIT_USAGE
    try:
        match = search_mod.matcher(args.query, args.regex, args.case_sensitive)
    except re.error as exc:
        print(f"bad regular expression: {exc}", file=sys.stderr)
        return EXIT_USAGE
    try:
        with open(args.path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        print(f"cannot read input: {exc}", file=sys.stderr)
        return EXIT_USAGE
    try:
        run = search_mod.search_urls if args.urls else search_mod.search
        result = run(data, match, args.path, args.kind, args.min_length, not args.no_xref, args.workers)
    except Exception as exc:  # never leak tracebacks to the user
        print(f"internal error: {exc.__class__.__name__}", file=sys.stderr)
        return EXIT_INTERNAL
    shown = result.hits[:args.limit] if args.limit else result.hits
    counts = search_mod.counts(result.hits)
    if args.json:
        sys.stdout.write(json.dumps({
            "format": result.format, "status": result.status, "total": len(result.hits),
            "shown": len(shown), "counts": counts, "matches": [hit.as_dict() for hit in shown],
            "diagnostics": [d.canonical() for d in result.diagnostics]}) + chr(10))
    else:
        groups = search_mod.grouped(result.hits)
        picked = groups[:args.limit or None]
        print("matches %d%s, %d distinct%s" % (
            len(result.hits), " (%s)" % ", ".join("%s=%d" % item for item in counts.items()) if counts else "",
            len(groups),
            "; showing first %d, use --limit 0 for all" % len(picked) if len(picked) < len(groups) else ""))
        for group in picked:
            hit, others = search_mod.merged(group), group[1:]
            where = " ".join(filter(None, [
                hit.member, "" if hit.offset is None else "%s:0x%x" % (hit.space, hit.offset),
                "+%d more" % len(others) if others else ""]))
            print(_printable("  %-10s %s%s" % (hit.kind, hit.value, "  [%s]" % where if where else ""), 400))
            if hit.detail:
                print(_printable("             %s" % hit.detail, 400))
            if hit.sites:
                extra = len(hit.sites) - 5
                print("             used at %s%s in %s" % (
                    ", ".join("0x%x" % s for s in hit.sites[:5]), " +%d" % extra if extra > 0 else "",
                    ", ".join("0x%x" % s for s in hit.functions[:5]) or "?"))
            elif hit.users:
                extra = len(hit.users) - 5
                print(_printable("             used by %s%s" % (
                    ", ".join(hit.users[:5]), " +%d" % extra if extra > 0 else ""), 600))
        for diag in result.diagnostics:
            print(_printable("diag    %s: %s" % (diag.code, diag.message)))
    return {"ok": EXIT_OK, "degraded": EXIT_DEGRADED, "failed": EXIT_FAILED}[result.status]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="reversesuite", add_help=True)
    sub = parser.add_subparsers(dest="cmd")
    analyze = sub.add_parser("analyze", help="analyze one PE file")
    analyze.add_argument("path")
    analyze.add_argument("--json", action="store_true", help="emit canonical JSON on stdout")
    analyze.add_argument("--workers", type=int, default=6, help="worker processes for the xref pass")
    analyze.add_argument("--no-xref", action="store_true", help="skip string xref resolution")
    analyze.add_argument("--min-string-length", type=int, default=strings_mod.MIN_LENGTH)
    analyze.add_argument("--disasm-out", default="", help="also stream disassembly to this JSONL path")
    analyze.add_argument("--valueflow", action="store_true",
                         help="run the experimental value-set pass (slower)")
    analyze.add_argument("--no-members", action="store_true",
                         help="for .apk/.ipa: list members but do not analyse them")
    analyze.add_argument("--dispatch", action="store_true",
                         help="for .dex/.apk: also add virtual/interface dispatch targets found in the dex")
    analyze.add_argument("--all-methods", action="store_true",
                         help="for .dex/.apk: keep framework/library methods in the DEX call graph")
    dis = sub.add_parser("disasm", help="stream disassembly to JSONL")
    dis.add_argument("path")
    dis.add_argument("--out", required=True)
    dis.add_argument("--gzip", action="store_true")
    dis.add_argument("--slim", action="store_true", help="write only address+mnemonic")
    dis.add_argument("--limit-bytes", type=int, default=0, help="disassemble only the first N bytes of .text")
    dis.add_argument("--workers", type=int, default=1, help="parallel worker processes")
    dis.add_argument("--cache-dir", default="", help="enable artifact cache in this directory")
    st = sub.add_parser("strings", help="extract ASCII/UTF-16LE strings with addresses")
    st.add_argument("path")
    st.add_argument("--json", action="store_true", help="emit JSON array on stdout")
    st.add_argument("--min-length", type=int, default=strings_mod.MIN_LENGTH)
    st.add_argument("--workers", type=int, default=6, help="worker processes for the xref pass")
    st.add_argument("--no-xref", action="store_true", help="skip string xref resolution")
    sv = sub.add_parser("serve", help="start the local API/UI server")
    sv.add_argument("--root", default="", help="optional allowlisted directory (omit to allow any absolute path)")
    sv.add_argument("--port", type=int, default=0)
    sv.add_argument("--workers", type=int, default=1)
    sv.add_argument("--token", default="", help="fixed token (default: random per session)")
    sv.add_argument("--parent-pid", type=int, default=0, help="exit when this process dies")
    sv.add_argument("--rate-limit", type=int, default=api_mod.RATE_LIMIT_REQUESTS,
                    help="requests per minute per client (0 disables)")
    sv.add_argument("--allow-private-urls", action="store_true",
                    help="allow URLs that resolve to private addresses")
    rp = sub.add_parser("report", help="render a comparison of two files as Markdown or HTML")
    rp.add_argument("left")
    rp.add_argument("right")
    rp.add_argument("--format", choices=("md", "html"), default="md")
    rp.add_argument("--out", default="", help="write to this path instead of stdout")
    rp.add_argument("--ignore-thunks", action="store_true")
    df = sub.add_parser("diff", help="compare two versions: PE by call graph, .apk/.ipa/.dex/.so by content")
    df.add_argument("left")
    df.add_argument("right")
    df.add_argument("--json", action="store_true", help="emit JSON on stdout")
    df.add_argument("--ignore-thunks", action="store_true", help="drop thunk edges before diffing")
    cg = sub.add_parser("calls", help="build the call graph (direct/tail/thunk edges)")
    cg.add_argument("path")
    cg.add_argument("--json", action="store_true", help="emit JSON on stdout")
    cg.add_argument("--valueflow", action="store_true", help="run the experimental value-set pass")
    fn = sub.add_parser("functions", help="discover function starts heuristically")
    fn.add_argument("path")
    fn.add_argument("--json", action="store_true", help="emit JSON array on stdout")
    fn.add_argument("--limit-bytes", type=int, default=0)
    fn.add_argument("--max-functions", type=int, default=200000)
    se = sub.add_parser("search", help="search strings and names in any supported file")
    se.add_argument("path")
    se.add_argument("query", nargs="?", default="", help="text to find (case-insensitive substring)")
    se.add_argument("--urls", action="store_true", help="find URLs; with a query, only URLs containing it")
    se.add_argument("--regex", action="store_true", help="treat the query as a Python regular expression")
    se.add_argument("--case-sensitive", action="store_true")
    se.add_argument("--kind", action="append", choices=search_mod.KINDS, default=[],
                    help="only this kind; repeat for several")
    se.add_argument("--limit", type=int, default=100, help="matches to print (0 = all)")
    se.add_argument("--min-length", type=int, default=strings_mod.MIN_LENGTH)
    se.add_argument("--no-xref", action="store_true", help="PE: skip looking up where matches are used")
    se.add_argument("--workers", type=int, default=6, help="worker processes for the xref pass")
    se.add_argument("--json", action="store_true", help="emit JSON on stdout")
    args = parser.parse_args(argv)

    if args.cmd == "search":
        return _search(args)

    if args.cmd in ("diff", "report"):
        code = _app_diff(args)
        if code is not None:
            return code

    if args.cmd == "serve":
        root = None
        if args.root:
            root = __import__("pathlib").Path(args.root).resolve()
            if not root.is_dir():
                print(f"root is not a directory: {root}", file=sys.stderr)
                return EXIT_USAGE
        try:
            server, token, thread = api_mod.serve(root, args.token or None, args.port, args.workers,
                                                  args.rate_limit, args.allow_private_urls)
        except OSError as exc:
            print(f"cannot bind: {exc}", file=sys.stderr)
            return EXIT_USAGE
        if args.parent_pid:
            api_mod.start_parent_watch(args.parent_pid)
        sys.stderr.write("PORT=%d TOKEN=%s\n" % (server.server_address[1], token))
        sys.stderr.flush()
        sys.stdout.write(json.dumps({"url": "http://127.0.0.1:%d/" % server.server_address[1],
                                     "port": server.server_address[1]}) + chr(10))
        sys.stdout.flush()
        try:
            while True:
                thread.join(1.0)
        except KeyboardInterrupt:
            server.shutdown()
        return EXIT_OK
    if args.cmd == "report":
        def load_doc(path):
            if path.lower().endswith(".json"):
                with open(path, "r", encoding="utf-8") as fh:
                    return json.load(fh)
            with open(path, "rb") as fh:
                return callgraph_mod.build(fh.read()).as_dict()

        try:
            left = load_doc(args.left)
            right = load_doc(args.right)
        except Exception as exc:
            print(f"cannot load inputs: {exc}", file=sys.stderr)
            return EXIT_USAGE
        result = diff_mod.diff_graphs(left, right, ignore_thunks=args.ignore_thunks)
        document = report_mod.render(result, args.left, args.right, args.format)
        if args.out:
            try:
                with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(document)
            except OSError as exc:
                print(f"cannot write report: {exc}", file=sys.stderr)
                return EXIT_USAGE
            sys.stdout.write(json.dumps({"out": args.out, "format": args.format,
                                         "bytes": len(document.encode("utf-8"))}) + chr(10))
        else:
            sys.stdout.write(document)
        return EXIT_OK
    if args.cmd == "diff":
        def load_doc(path):
            if path.lower().endswith(".json"):
                with open(path, "r", encoding="utf-8") as fh:
                    return json.load(fh)
            with open(path, "rb") as fh:
                return callgraph_mod.build(fh.read()).as_dict()

        try:
            left = load_doc(args.left)
            right = load_doc(args.right)
        except Exception as exc:
            print(f"cannot load inputs: {exc}", file=sys.stderr)
            return EXIT_USAGE
        result = diff_mod.diff_graphs(left, right, ignore_thunks=args.ignore_thunks)
        if args.json:
            sys.stdout.write(json.dumps(result.as_dict()) + chr(10))
        else:
            s = result.summary()
            print("nodes  +%d -%d ~%d(moved) ~%d(similar)" % (
                s["nodes"]["added"], s["nodes"]["removed"], s["nodes"]["moved"], s["nodes"]["similar"]))
            print("edges  +%d -%d =%d" % (s["edges"]["added"], s["edges"]["removed"], s["edges"]["unchanged"]))
            for node in result.added_nodes[:5]:
                print("  + node 0x%x size=%d" % (node.address, node.size))
            for node in result.removed_nodes[:5]:
                print("  - node 0x%x size=%d" % (node.address, node.size))
            for node, to in result.moved_nodes[:5]:
                print("  ~ node 0x%x -> 0x%x" % (node.address, to))
            for edge in result.added_edges[:5]:
                print("  + edge 0x%x -> 0x%x %s" % (edge.caller, edge.callee or 0, edge.kind))
            for edge in result.removed_edges[:5]:
                print("  - edge 0x%x -> 0x%x %s" % (edge.caller, edge.callee or 0, edge.kind))
        return EXIT_OK
    if args.cmd == "calls":
        try:
            with open(args.path, "rb") as fh:
                data = fh.read()
        except OSError as exc:
            print(f"cannot read input: {exc}", file=sys.stderr)
            return EXIT_USAGE
        try:
            graph = callgraph_mod.build(data, use_valueflow=bool(getattr(args, "valueflow", False)))
        except Exception as exc:
            print(f"cannot build call graph: {exc}", file=sys.stderr)
            return EXIT_FAILED
        if graph.skipped:
            print(f"call graph skipped: {graph.skipped}", file=sys.stderr)
            return EXIT_DEGRADED
        if args.json:
            sys.stdout.write(json.dumps(graph.as_dict()) + chr(10))
        else:
            kinds = {}
            for edge in graph.edges:
                kinds[edge.kind] = kinds.get(edge.kind, 0) + 1
            print("nodes %d edges %d (%s) indirect %d imports %d unresolved %d" % (
                len(graph.nodes), len(graph.edges),
                ", ".join("%s=%d" % (k, v) for k, v in sorted(kinds.items())) or "none",
                graph.indirect_calls, graph.import_calls, graph.unresolved_calls))
            for edge in graph.edges[:10]:
                target = ("0x%x" % edge.callee) if edge.callee is not None else (edge.name or "?")
                print("  0x%x -> %s  %s @0x%x" % (edge.caller, target, edge.kind, edge.site))
        return EXIT_OK
    if args.cmd == "strings":
        try:
            with open(args.path, "rb") as fh:
                data = fh.read()
        except OSError as exc:
            print(f"cannot read input: {exc}", file=sys.stderr)
            return EXIT_USAGE
        try:
            items = strings_mod.extract(data, args.min_length)
            code = loader.code_section(data)
            text = loader.text_bytes(data) if code else b""
        except Exception as exc:
            print(f"cannot scan strings: {exc}", file=sys.stderr)
            return EXIT_FAILED
        reason = None if args.no_xref else strings_mod.xref_skip_reason(len(text))
        if not args.no_xref and reason is None:
            xrefs = strings_mod.find_xrefs(text, items, workers=args.workers,
                                           arch=loader.arch(data) or "", delta=loader.va_delta(data))
            items = [replace(s, xrefs=xrefs.get(s.address, ())) for s in items]
        payload = {
            "count": len(items),
            "ascii": sum(1 for s in items if s.encoding == "ascii"),
            "utf16le": sum(1 for s in items if s.encoding == "utf16le"),
            "with_xref": sum(1 for s in items if s.xrefs),
            "xref_skipped": reason,
            "strings": [{"address": s.address, "encoding": s.encoding, "section": s.section,
                         "length": s.length, "value": s.value, "xrefs": list(s.xrefs)} for s in items],
        }
        if args.json:
            sys.stdout.write(json.dumps(payload) + chr(10))
        else:
            print("strings: %d (ascii=%d utf16le=%d) xref=%d%s" % (
                payload["count"], payload["ascii"], payload["utf16le"], payload["with_xref"],
                " skipped=" + reason if reason else ""))
            for item in items[:10]:
                print("  0x%x %-7s %-8s %r" % (item.address, item.encoding, item.section, item.value[:40]))
        return EXIT_OK
    if args.cmd == "functions":
        try:
            with open(args.path, "rb") as fh:
                data = fh.read()
        except OSError as exc:
            print(f"cannot read input: {exc}", file=sys.stderr)
            return EXIT_USAGE
        try:
            code = pe_code.survey(data, limit_bytes=args.limit_bytes or 0)
        except Exception as exc:
            print(f"cannot locate sections: {exc}", file=sys.stderr)
            return EXIT_FAILED
        for diag in code.diagnostics:
            print(f"{diag.code}: {diag.message}", file=sys.stderr)
        found = code.functions[: args.max_functions]
        payload = {"count": len(found), "functions": [f.as_dict() for f in found]}
        if args.json:
            sys.stdout.write(json.dumps(payload) + chr(10))
        else:
            print(f"functions: {len(found)}")
            for item in found[:10]:
                srcs = ",".join(item.sources)
                print("  0x%x size=%d sources=%s conf=%d" % (item.start, item.size, srcs, item.confidence_permille))
        return EXIT_OK

    if args.cmd == "disasm":
        if not args.path or not args.out:
            print("disasm requires path and --out", file=sys.stderr)
            return EXIT_USAGE
        try:
            with open(args.path, "rb") as fh:
                data = fh.read()
        except OSError as exc:
            print(f"cannot read input: {exc}", file=sys.stderr)
            return EXIT_USAGE
        try:
            text = loader.text_bytes(data)
            arch = loader.arch(data)
            if arch is None:
                raise ValueError("unsupported machine type")
        except Exception as exc:
            print(f"cannot locate .text: {exc}", file=sys.stderr)
            return EXIT_FAILED
        if args.limit_bytes:
            text = text[: args.limit_bytes]
        if args.limit_bytes:
            key_bytes = text
        else:
            key_bytes = text
        file_sha = hashlib.sha256(data).hexdigest()
        cache = cache_mod.Cache(__import__("pathlib").Path(args.cache_dir)) if args.cache_dir else None
        key = cache_mod.make_key(file_sha, mode="disasm", slim=args.slim, gzip=args.gzip,
                                 limit=args.limit_bytes, arch=arch, resync=True) if cache else ""
        if cache is not None:
            hit = cache.get(key)
            if hit is not None:
                shutil.copyfile(hit, args.out)
                sys.stdout.write(json.dumps({"cached": True, "out": args.out,
                                             "file_bytes": os.path.getsize(args.out)}) + chr(10))
                return EXIT_OK
        try:
            summary = disasm.write_stream(text, __import__("pathlib").Path(args.out), args.gzip, args.slim, workers=args.workers, arch=arch)
        except Exception as exc:
            print(f"internal error: {exc.__class__.__name__}", file=sys.stderr)
            return EXIT_INTERNAL
        summary["cached"] = False
        if cache is not None:
            cache.put(key, __import__("pathlib").Path(args.out), {"mode": "disasm", "slim": args.slim})
        sys.stdout.write(json.dumps(summary) + chr(10))
        return EXIT_OK

    if args.cmd != "analyze":
        parser.print_help(sys.stderr)
        return EXIT_USAGE

    try:
        with open(args.path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        print(f"cannot read input: {exc}", file=sys.stderr)
        return EXIT_USAGE

    detected = formats.detect(data, args.path)
    if detected != formats.FORMAT_PE:
        try:
            multi = analysis_mod.analyze_bytes(data, args.path, args.min_string_length,
                                               do_functions=True,
                                               include_members=not args.no_members)
        except Exception as exc:  # never leak tracebacks to the user
            print(f"internal error: {exc.__class__.__name__}", file=sys.stderr)
            return EXIT_INTERNAL
        dex_graph = None
        if detected in (formats.FORMAT_DEX, formats.FORMAT_APK):
            if detected == formats.FORMAT_APK:
                dex_graph = analysis_mod.dex_call_graph_for_container(
                    data, args.all_methods, resolve_dispatch=args.dispatch)
            else:
                dex_graph = analysis_mod.dex_call_graph(
                    data, args.all_methods, resolve_dispatch=args.dispatch)
        if args.json:
            payload = json.loads(multi.to_canonical_json())
            if dex_graph is not None:
                payload["dex_graph"] = dex_graph.as_dict()
            sys.stdout.write(json.dumps(payload, sort_keys=True, ensure_ascii=False))
            sys.stdout.write(chr(10))
        else:
            counts: dict = {}
            for item in multi.findings:
                counts[item.kind] = counts.get(item.kind, 0) + 1
            print("target  %s  %d bytes" % (multi.target_sha256[:16], multi.target_size))
            print("kit     %s   format=%s" % (multi.target_kind, detected))
            print("status  %s" % multi.status)
            print("findings %d  diagnostics %d" % (len(multi.findings), len(multi.diagnostics)))
            for kind in sorted(counts):
                print("  %-12s %d" % (kind, counts[kind]))
            _print_identity(multi.findings)
            if dex_graph is not None:
                stats = dex_graph.as_dict()["stats"]
                print("dexgraph %d nodes / %d edges (methods scanned %d, framework hidden %d)" % (
                    stats["methods"], stats["edges"], stats["scanned"], stats["hidden_framework"]))
            for diag in multi.diagnostics[:20]:
                print("diag    %s: %s" % (diag.code, diag.message))
        return {"ok": EXIT_OK, "degraded": EXIT_DEGRADED, "failed": EXIT_FAILED}[multi.status]

    try:
        result = loader.parse(data)
    except Exception as exc:  # never leak tracebacks to the user
        print(f"internal error: {exc.__class__.__name__}", file=sys.stderr)
        return EXIT_INTERNAL

    extra: dict = {"functions": 0, "strings": 0, "ascii": 0, "utf16le": 0, "with_xref": 0, "edges": 0, "indirect_calls": 0,
                   "xref_skipped": None}
    if result.status != "failed":
        try:
            code = pe_code.survey(data)
            text, found = code.text, code.functions
            result.diagnostics.extend(code.diagnostics + pe_code.graph_diagnostics(code, bool(args.valueflow)))
            if code.degraded:
                result.status = "degraded"
            items = strings_mod.extract(data, args.min_string_length)
            reason = strings_mod.xref_skip_reason(len(text)) or ("disabled" if args.no_xref else None)
            if reason is None:
                xrefs = (strings_mod.find_xrefs(text, items, workers=args.workers, arch=code.arch,
                                                delta=loader.va_delta(data)) if code.graph_supported else {})
                items = [replace(s, xrefs=xrefs.get(s.address, ())) for s in items]
            else:
                result.diagnostics.append(schema.Diagnostic(
                    strings_mod.XREF_SKIP_TEXT_TOO_LARGE, "xref pass skipped", "info",
                    {"text_bytes": len(text), "cap": strings_mod.MAX_XREF_TEXT_BYTES,
                     "reason": reason}))
            graph = (callgraph_mod.build(data, funcs=found, use_valueflow=bool(args.valueflow))
                     if found and code.graph_supported else callgraph_mod.CallGraph())
            result.findings.extend(schema.enforce_rules(
                functions_mod.to_findings(found) + strings_mod.to_findings(items) + callgraph_mod.to_findings(graph)))
            extra = {"functions": len(found), "strings": len(items),
                     "ascii": sum(1 for s in items if s.encoding == "ascii"),
                     "utf16le": sum(1 for s in items if s.encoding == "utf16le"),
                     "with_xref": sum(1 for s in items if s.xrefs),
                     "edges": len(graph.edges),
                     "indirect_calls": graph.indirect_calls,
                     "xref_skipped": reason}
        except Exception as exc:
            result.status = "degraded"
            result.diagnostics.append(schema.Diagnostic(
                "analysis.partial", f"functions/strings pass failed: {exc.__class__.__name__}", "warn", {}))
        if args.disasm_out:
            try:
                summary = disasm.write_stream(text, __import__("pathlib").Path(args.disasm_out),
                                              False, False, workers=args.workers,
                                              arch=code.arch or "x64")
                extra["disasm"] = summary
            except Exception as exc:
                result.diagnostics.append(schema.Diagnostic(
                    "analysis.disasm_failed", f"disassembly failed: {exc.__class__.__name__}", "warn", {}))

    if args.json:
        sys.stdout.write(result.to_canonical_json())
        sys.stdout.write(chr(10))
    else:
        print("target  %s  %d bytes" % (result.target_sha256[:16], result.target_size))
        print("status  %s" % result.status)
        print("findings %d  diagnostics %d" % (len(result.findings), len(result.diagnostics)))
        _print_identity(result.findings)
        print("functions %d" % extra["functions"])
        print("edges    %d  indirect_calls %d" % (extra["edges"], extra["indirect_calls"]))
        print("strings  %d (ascii=%d utf16le=%d) xref=%d%s" % (
            extra["strings"], extra["ascii"], extra["utf16le"], extra["with_xref"],
            " skipped=" + extra["xref_skipped"] if extra["xref_skipped"] else ""))
        for diag in result.diagnostics:
            print("diag    %s: %s" % (diag.code, diag.message))

    return {"ok": EXIT_OK, "degraded": EXIT_DEGRADED, "failed": EXIT_FAILED}[result.status]


if __name__ == "__main__":
    raise SystemExit(main())
