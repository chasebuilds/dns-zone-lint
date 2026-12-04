"""Glue between the parser and the rules: builds shared knowledge, runs rules, applies suppressions."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from . import emailauth as ea
from .model import SEVERITY_RANK, Finding, Zone
from .names import ROOT, split_labels
from .parser import parse_file, parse_text
from .rules import RULES, Ctx, dkim_records, run_rules


@dataclass
class LintResult:
    zones: list[Zone]
    findings: list[Finding] = field(default_factory=list)
    suppressed: int = 0
    email: dict[str, dict] = field(default_factory=dict)

    def counts(self) -> dict[str, int]:
        c = {"error": 0, "warning": 0, "info": 0}
        for f in self.findings:
            c[f.severity] += 1
        return c

    def worst(self) -> str | None:
        return max((f.severity for f in self.findings), key=SEVERITY_RANK.get, default=None)


def build_knowledge(zones: list[Zone]) -> tuple[ea.Knowledge, set[str]]:
    txt: dict[str, list[str]] = {}
    addresses: set[str] = set()
    mx: set[str] = set()
    names: set[str] = set()
    include_targets: set[str] = set()
    for z in zones:
        for r in z.records:
            names.add(r.owner)
            if r.rtype == "TXT":
                txt.setdefault(r.owner.rstrip("."), []).append(r.text)
                if ea.is_spf(r.text):
                    spf = ea.parse_spf(r.text)
                    for t in spf.terms:
                        if t.name in ("include", "redirect") and t.domain and not t.macro:
                            include_targets.add(t.domain.rstrip("."))
            elif r.rtype in ("A", "AAAA"):
                addresses.add(r.owner)
            elif r.rtype == "MX":
                mx.add(r.owner)
    apexes = [z.origin for z in zones if z.origin != ROOT and z.authoritative]
    return ea.Knowledge(apexes, txt, addresses, mx, names), include_targets


def email_summary(ctx: Ctx) -> dict:
    apex = ctx.apex
    out: dict = {"domain": apex, "spf": None, "dmarc": None, "dkim": [], "mta_sts": False, "tls_rpt": False,
                 "mx": [r.target for r in ctx.rrs(apex, "MX")]}
    spf = [r for r in ctx.txt_at(apex) if ea.is_spf(r.text)]
    if spf:
        p = ea.parse_spf(spf[0].text)
        rep = ea.count_lookups(apex, p, ctx.kb)
        a = p.all_term
        out["spf"] = {"text": spf[0].text, "count": len(spf), "all": a.raw if a else None,
                      "lookups": rep.count, "unknown": rep.unknown, "voids": rep.voids, "errors": p.errors + rep.errors,
                      "steps": [{"term": s.term, "domain": s.domain, "cost": s.cost, "note": s.note, "depth": s.depth} for s in rep.steps]}
    dmarc = [r for r in ctx.txt_at("_dmarc." + apex) if ea.is_dmarc(r.text)]
    if dmarc:
        d = ea.parse_dmarc(dmarc[0].text)
        out["dmarc"] = {"text": dmarc[0].text, "policy": d.policy, "sp": d.tags.get("sp"), "pct": d.pct,
                        "rua": d.report_uris("rua"), "errors": d.errors, "count": len(dmarc)}
    for r, d in dkim_records(ctx):
        out["dkim"].append({"selector": split_labels(r.owner)[0], "name": r.owner, "type": d.key_type,
                            "bits": d.key_bits, "testing": d.testing, "revoked": d.revoked, "errors": d.errors})
    out["mta_sts"] = any(r.text.startswith("v=STSv1") for r in ctx.txt_at("_mta-sts." + apex))
    out["tls_rpt"] = any(r.text.startswith("v=TLSRPTv1") for r in ctx.txt_at("_smtp._tls." + apex))
    return out


def lint_zones(zones: list[Zone], disable: set[str] | None = None, only: set[str] | None = None) -> LintResult:
    disable = {c.upper() for c in (disable or set())}
    kb, include_targets = build_knowledge(zones)
    result = LintResult(zones)
    for z in zones:
        file_off = set().union(*z.file_disabled.values()) if z.file_disabled else set()
        for e in z.errors:
            f = Finding("DZ000", "error", e.message, e.file or z.file, max(e.line, 1), "", z.origin)
            if "DZ000" in disable or "DZ000" in z.file_disabled.get(f.file, set()):
                result.suppressed += 1
            else:
                result.findings.append(f)
        ctx = Ctx(z, kb, include_targets)
        for f, rec in run_rules(ctx, only):
            off = disable | z.file_disabled.get(f.file, set()) | (rec.disabled if rec else set())
            if not rec:
                off = off | file_off
            if f.code in off:
                result.suppressed += 1
                continue
            result.findings.append(f)
        if z.records:
            result.email[z.origin] = email_summary(ctx)
    result.findings.sort(key=Finding.sort_key)
    return result


def lint_paths(paths: list[str | Path], origin: str | None = None, disable: set[str] | None = None) -> LintResult:
    zones = [parse_file(p, origin if len(paths) == 1 else None) for p in paths]
    return lint_zones(zones, disable)


def lint_text(text: str, origin: str = "example.com.", disable: set[str] | None = None, extra: list[str] | None = None,
              only: set[str] | None = None) -> LintResult:
    """Convenience for tests and the API: lint zone text (plus optional extra zone texts)."""
    zones = [parse_text(text, origin, "zone.txt")]
    for i, t in enumerate(extra or []):
        zones.append(parse_text(t, None, f"extra{i}.txt"))
    return lint_zones(zones, disable, only)


__all__ = ["RULES", "LintResult", "lint_paths", "lint_text", "lint_zones"]
