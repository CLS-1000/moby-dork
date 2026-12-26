"""moby-dork — Headless CLI & Pipeline Interface.

Routes headless operations through the neutral AST parser, deterministic
hashing engine, dialect compilers, and CT triage modules.
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from . import ct_triage, phone, vault
from .dialects import BUDGET, DIALECTS, Truncation, Unsupported, emit, leaves
from .hashing import canonical, hash_id
from .parser import ParseError, parse


def compile_query(raw: str, dialect: str) -> dict:
    """Parse raw query to AST and emit target dialect with diagnostics."""
    diagnostics: List[str] = []
    try:
        ast = parse(raw)
        hid = hash_id(ast)
        canon = canonical(ast)
        leaf_count = len(list(leaves(ast)))
    except Exception as e:
        return {
            "raw": raw,
            "hash_id": "",
            "canonical": "",
            "dialect": dialect,
            "emitted": "",
            "tokens": 0,
            "diagnostics": [f"PARSER ERROR: {e}"],
        }

    try:
        out = emit(ast, dialect)
    except Unsupported as e:
        diagnostics.append(f"UNSUPPORTED: {e}")
        out = ""
    except Truncation as e:
        diagnostics.append(f"TRUNCATION: {e}")
        out = ""

    return {
        "raw": raw,
        "hash_id": hid,
        "canonical": canon,
        "dialect": dialect,
        "emitted": out,
        "tokens": leaf_count,
        "diagnostics": diagnostics,
    }


def cmd_compile(args) -> int:
    res = compile_query(args.query, args.dialect.lower())
    con = None if getattr(args, "no_save", False) else vault.connect()

    if con and res["hash_id"]:
        vault.save(
            con,
            hash_id=res["hash_id"],
            raw=res["raw"],
            canonical=res["canonical"],
            dialect=res["dialect"],
            emitted=res["emitted"],
            diagnostics=res["diagnostics"],
        )

    if getattr(args, "json", False):
        print(json.dumps(res, indent=2))
    else:
        if res["diagnostics"]:
            for d in res["diagnostics"]:
                print(f"[{res['dialect'].upper()}] {d}", file=sys.stderr)
            return 1
        val = res["emitted"]
        print(json.dumps(val, indent=2) if isinstance(val, dict) else val)
    return 0 if not res["diagnostics"] else 1


def cmd_matrix(args) -> int:
    dialects = DIALECTS
    results = [compile_query(args.query, d) for d in dialects]

    if not getattr(args, "no_save", False):
        con = vault.connect()
        for r in results:
            if r["hash_id"]:
                vault.save(
                    con,
                    hash_id=r["hash_id"],
                    raw=r["raw"],
                    canonical=r["canonical"],
                    dialect=r["dialect"],
                    emitted=r["emitted"],
                    diagnostics=r["diagnostics"],
                )

    if getattr(args, "json", False):
        print(json.dumps(results, indent=2))
    else:
        print(f"\nQuery: {args.query}")
        if results:
            print(f"Tokens: {results[0]['tokens']}/{BUDGET} | AST Hash: {results[0]['hash_id']}\n")
        for r in results:
            d_name = r["dialect"].upper().ljust(14)
            if r["diagnostics"]:
                print(f"{d_name} -> {r['diagnostics'][0]}")
            else:
                val = r["emitted"]
                rendered = json.dumps(val) if isinstance(val, dict) else val
                print(f"{d_name} -> {rendered}")
        print()
    return 0


def cmd_crtsh(args) -> int:
    records = ct_triage.triage(
        args.apex, do_dns=not getattr(args, "no_dns", False), cap=getattr(args, "cap", ct_triage.MAX_EXCLUDE)
    )
    exclusions = ct_triage.exclusion_list(records)
    payload = {
        "apex": args.apex,
        "dns_verified": not getattr(args, "no_dns", False),
        "hosts": [r.__dict__ for r in records],
        "exclusion_list": exclusions,
        "exclusion_query": " ".join(exclusions),
    }

    if getattr(args, "json", False):
        print(json.dumps(payload, indent=2))
    else:
        print(f"\n=== CT Triage: {args.apex} (Capped at {args.cap}) ===")
        for r in records:
            res_str = "RESOLVES" if r.resolves else "DEAD"
            print(f"  {r.host.ljust(35)} [{r.category.upper()}] [{res_str}]")
        if exclusions:
            print(f"\nExclusion tokens ({len(exclusions)} tokens):")
            print(f"  {' '.join(exclusions)}\n")
        else:
            print("\nNo exclusions generated.\n")
    return 0


def cmd_phone(args) -> int:
    try:
        report = phone.check(args.number, args.region)
    except phone.PhoneError as e:
        print(f"[PHONE] {e}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
        return 0

    print(f"\n=== Phone check: {report.international} ===")
    rows = [
        ("valid", "yes" if report.valid else "no"),
        ("area", report.area or "unknown"),
        ("line type", report.line_type),
        ("carrier", report.carrier or "unknown"),
        ("timezone", ", ".join(report.timezones) or "unknown"),
    ]
    for label, value in rows:
        print(f"  {label.ljust(10)} {value}")
    for note in report.notes:
        print(f"  - {note}")
    for label, query in report.queries.items():
        print(f"\n{label}:")
        print(f"  {compile_query(query, 'google')['emitted']}")
    print()
    return 0


def cmd_vault(args) -> int:
    con = vault.connect()
    if args.action == "list":
        records = [vault.to_record(r) for r in vault.recent(con)]
        if getattr(args, "json", False):
            print(json.dumps(records, indent=2))
        else:
            for r in records:
                emit_val = r["emitted"]
                preview = json.dumps(emit_val) if isinstance(emit_val, dict) else str(emit_val)
                if len(preview) > 60:
                    preview = preview[:57] + "..."
                print(f"{r['hash_id']} | {r['dialect'].ljust(13)} | {preview}")
    elif args.action == "export":
        n = vault.export_ndjson(con, args.path)
        print(f"Exported {n} records to {args.path}", file=sys.stderr)
    return 0


def cmd_gui(args) -> int:
    from .gui import main as gui_main
    gui_main()
    return 0


def cmd_console(args) -> int:
    from .console import main as console_main
    console_main()
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="moby-dork",
        description="Deterministic OSINT query compiler, dialect translator, and CT triage toolkit."
    )
    sub = p.add_subparsers(dest="cmd", required=False)

    sc = sub.add_parser("compile", help="compile query into a single target dialect")
    sc.add_argument("query", help="raw input query")
    sc.add_argument("-d", "--dialect", default="google", choices=DIALECTS, help="target search dialect")
    sc.add_argument("--json", action="store_true", help="output as JSON structure")
    sc.add_argument("--no-save", action="store_true", help="skip persisting to vault")
    sc.set_defaults(func=cmd_compile)

    sm = sub.add_parser("matrix", help="compile query across all 6 supported dialects")
    sm.add_argument("query", help="raw input query")
    sm.add_argument("--json", action="store_true", help="output matrix as JSON")
    sm.add_argument("--no-save", action="store_true", help="skip persisting to vault")
    sm.set_defaults(func=cmd_matrix)

    st = sub.add_parser("crtsh", help="passive subdomain triage from crt.sh logs")
    st.add_argument("apex", help="apex domain (e.g. oregon.gov)")
    st.add_argument("--no-dns", action="store_true", help="skip DNS pre-flight verification")
    st.add_argument("--cap", type=int, default=ct_triage.MAX_EXCLUDE, help="max exclusion tokens (default: 5)")
    st.add_argument("--json", action="store_true", help="output results as JSON")
    st.set_defaults(func=cmd_crtsh)

    sp = sub.add_parser("phone", help="offline phone-number check with spam/business queries")
    sp.add_argument("number", help='phone number, quoted (e.g. "(503) 555-0100")')
    sp.add_argument("--region", default=phone.DEFAULT_REGION, help="country for local numbers (default: US)")
    sp.add_argument("--json", action="store_true", help="output results as JSON")
    sp.set_defaults(func=cmd_phone)

    sv = sub.add_parser("vault", help="inspect or export dork vault records")
    sv_sub = sv.add_subparsers(dest="action", required=True)
    sv_list = sv_sub.add_parser("list", help="list recent saved queries")
    sv_list.add_argument("--json", action="store_true", help="output rows as JSON")
    sv_list.set_defaults(func=cmd_vault)
    sv_exp = sv_sub.add_parser("export", help="export vault to NDJSON file")
    sv_exp.add_argument("path", help="destination file path")
    sv_exp.set_defaults(func=cmd_vault)

    sg = sub.add_parser("gui", help="launch interactive Textual terminal UI")
    sg.set_defaults(func=cmd_gui)

    sk = sub.add_parser("console", help="launch Toad-style single-stream console")
    sk.set_defaults(func=cmd_console)

    # Legacy flags on root parser
    p.add_argument("--matrix", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--target", choices=DIALECTS, default=None, help=argparse.SUPPRESS)
    p.add_argument("--crtsh", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--exclude-subs", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--json", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--no-save", action="store_true", help=argparse.SUPPRESS)

    return p


def main(argv: Optional[List[str]] = None) -> int:
    raw_args = list(sys.argv[1:] if argv is None else argv)

    # Pre-parse normalization for legacy syntax:
    # Rewrite: --matrix "query" -> matrix "query"
    # Rewrite: --target <dialect> "query" -> compile "query" -d <dialect>
    # Rewrite: --crtsh <apex> -> crtsh <apex>
    if "--matrix" in raw_args:
        raw_args.remove("--matrix")
        raw_args.insert(0, "matrix")
    elif "--target" in raw_args:
        t_idx = raw_args.index("--target")
        if t_idx + 1 < len(raw_args):
            tgt = raw_args.pop(t_idx + 1)
            raw_args.remove("--target")
            raw_args.insert(0, "compile")
            raw_args.extend(["-d", tgt])
    elif "--crtsh" in raw_args:
        raw_args.remove("--crtsh")
        raw_args.insert(0, "crtsh")

    parser = build_parser()
    args = parser.parse_args(raw_args)

    if hasattr(args, "func"):
        return args.func(args)

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
