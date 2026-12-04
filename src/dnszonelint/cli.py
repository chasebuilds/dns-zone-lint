"""Command line: lint, spf, dmarc, rules."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from . import emailauth as ea
from .html_report import to_html
from .lint import LintResult, build_knowledge, lint_zones
from .model import SEVERITY_RANK
from .output import to_json, to_sarif, to_text
from .parser import encode_string, parse_file, parse_text
from .rules import RULES


def _emit(text: str, out: str | None) -> None:
    if out:
        Path(out).write_text(text, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(text)


def _exit_code(result: LintResult, fail_on: str) -> int:
    if fail_on == "never":
        return 0
    worst = result.worst()
    return 1 if worst and SEVERITY_RANK[worst] >= SEVERITY_RANK[fail_on] else 0


def _render(result: LintResult, fmt: str, hints: bool = True) -> str:
    if fmt == "json":
        return to_json(result)
    if fmt == "sarif":
        return to_sarif(result)
    if fmt == "html":
        return to_html(result)
    return to_text(result, hints)


def _txt_record(owner: str, text: str) -> str:
    raw = text.encode("utf-8")
    chunks = [raw[i : i + 255] for i in range(0, len(raw), 255)] or [b""]
    return f"{owner} 300 IN TXT {' '.join(encode_string(c) for c in chunks)}\n"


def _domain(d: str) -> str:
    return d if d.endswith(".") else d + "."


def cmd_lint(a: argparse.Namespace) -> int:
    missing = [p for p in a.zonefiles if not Path(p).is_file()]
    if missing:
        print(f"dns-zone-lint: file not found: {', '.join(missing)}", file=sys.stderr)
        return 2
    if a.origin and len(a.zonefiles) > 1:
        print("dns-zone-lint: --origin applies to a single zone file; name files like example.com.zone instead", file=sys.stderr)
        return 2
    zones = [parse_file(p, a.origin) for p in a.zonefiles]
    disable = {c.strip().upper() for c in (a.disable or "").split(",") if c.strip()}
    result = lint_zones(zones, disable)
    _emit(_render(result, a.format, not a.no_hints), a.output)
    if all(not z.records for z in zones):
        return 2
    return _exit_code(result, a.fail_on)


def _single(owner: str, text: str, codes: set[str], zonefiles: list[str]) -> LintResult:
    zone = parse_text(_txt_record(owner, text), None, "<record>")
    zone.authoritative = False  # a lone record says nothing about which names exist
    zone.origin = owner
    if owner.startswith("_dmarc."):
        zone.origin = owner[len("_dmarc."):]
    zones = [zone] + [parse_file(p) for p in zonefiles]
    return lint_zones(zones, only=codes)


def cmd_spf(a: argparse.Namespace) -> int:
    domain = _domain(a.domain)
    spf = ea.parse_spf(a.record)
    zones = [parse_file(p) for p in a.zone]
    kb, _ = build_knowledge(zones)
    rep = ea.count_lookups(domain, spf, kb)
    result = _single(domain, a.record, {"SP002", "SP003", "SP004", "SP005", "SP007", "SP008"}, a.zone)
    result.findings = [f for f in result.findings if f.file == "<record>"]
    if a.format == "json":
        doc = {"record": a.record, "domain": domain, "lookups": rep.count, "exact": rep.exact, "unknown": rep.unknown,
               "voids": rep.voids, "errors": spf.errors + rep.errors,
               "terms": [{"raw": t.raw, "kind": t.kind, "name": t.name, "qualifier": t.qualifier, "domain": t.domain} for t in spf.terms],
               "steps": [vars(s) for s in rep.steps], "findings": [f.to_dict() for f in result.findings]}
        print(json.dumps(doc, indent=2))
    else:
        print(f"SPF for {domain}: {a.record}")
        for s in rep.steps:
            cost = "1+?" if s.cost is None else str(s.cost)
            print(f"  {'  ' * s.depth}{cost:>4}  {s.term:<36} {s.note}")
        more = f" + unknown nested cost of {len(rep.unknown)} external include(s)" if rep.unknown else " (exact)"
        print(f"DNS lookups: {rep.count}{more}; limit 10")
        for f in result.findings:
            print(f"  {f.code} [{f.severity}] {f.message}")
        if not result.findings:
            print("  no findings")
    return _exit_code(result, a.fail_on)


def cmd_dmarc(a: argparse.Namespace) -> int:
    domain = _domain(a.domain)
    d = ea.parse_dmarc(a.record)
    result = _single("_dmarc." + domain, a.record, {"DM002", "DM003", "DM004", "DM005"}, a.zone)
    result.findings = [f for f in result.findings if f.file == "<record>"]
    if a.format == "json":
        print(json.dumps({"record": a.record, "domain": domain, "tags": d.tags, "errors": d.errors, "warnings": d.warnings,
                          "findings": [f.to_dict() for f in result.findings]}, indent=2))
    else:
        print(f"DMARC for {domain}: {a.record}")
        for k, v in d.tags.items():
            print(f"  {k:<6} {v}")
        for f in result.findings:
            print(f"  {f.code} [{f.severity}] {f.message}")
        if not result.findings:
            print("  no findings")
    return _exit_code(result, a.fail_on)


def cmd_rules(a: argparse.Namespace) -> int:
    if a.format == "json":
        print(json.dumps([{"code": r.code, "title": r.title, "severity": r.severity, "category": r.category,
                           "citation": r.citation, "hint": r.hint} for r in RULES.values()], indent=2))
    elif a.format == "markdown":
        print("| Code | Rule | Severity | Reference | Fix |")
        print("|---|---|---|---|---|")
        for r in RULES.values():
            print(f"| {r.code} | {r.title} | {r.severity} | {r.citation} | {r.hint} |")
    else:
        for r in RULES.values():
            print(f"{r.code}  {r.severity:<7} {r.title}  [{r.citation}]")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="dns-zone-lint", description="Offline DNS zone file and email-auth record linter. Makes no network calls.")
    p.add_argument("--version", action="version", version=f"dns-zone-lint {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    lp = sub.add_parser("lint", help="lint one or more zone files")
    lp.add_argument("zonefiles", nargs="+")
    lp.add_argument("--origin", help="zone apex (default: leading $ORIGIN, else taken from the file name)")
    lp.add_argument("-f", "--format", choices=["text", "json", "sarif", "html"], default="text")
    lp.add_argument("-o", "--output", help="write the report to this file")
    lp.add_argument("--fail-on", choices=["error", "warning", "info", "never"], default="error")
    lp.add_argument("--disable", help="comma-separated rule codes to skip")
    lp.add_argument("--no-hints", action="store_true", help="text output without fix hints")
    lp.set_defaults(func=cmd_lint)

    sp = sub.add_parser("spf", help="check one SPF record string")
    sp.add_argument("record")
    sp.add_argument("--domain", default="example.com")
    sp.add_argument("--zone", action="append", default=[], help="zone file whose SPF records may be followed (repeatable)")
    sp.add_argument("-f", "--format", choices=["text", "json"], default="text")
    sp.add_argument("--fail-on", choices=["error", "warning", "info", "never"], default="error")
    sp.set_defaults(func=cmd_spf)

    dp = sub.add_parser("dmarc", help="check one DMARC record string")
    dp.add_argument("record")
    dp.add_argument("--domain", default="example.com")
    dp.add_argument("--zone", action="append", default=[], help="zone file that may hold report authorization records")
    dp.add_argument("-f", "--format", choices=["text", "json"], default="text")
    dp.add_argument("--fail-on", choices=["error", "warning", "info", "never"], default="error")
    dp.set_defaults(func=cmd_dmarc)

    rp = sub.add_parser("rules", help="list every rule with its citation")
    rp.add_argument("-f", "--format", choices=["text", "json", "markdown"], default="text")
    rp.set_defaults(func=cmd_rules)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
