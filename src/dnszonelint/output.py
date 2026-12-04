"""Text, JSON and SARIF 2.1.0 reporters."""

from __future__ import annotations

import json

from . import __version__
from .lint import LintResult
from .rules import RULES

SARIF_LEVEL = {"error": "error", "warning": "warning", "info": "note"}


def to_text(result: LintResult, hints: bool = True) -> str:
    lines = []
    for f in result.findings:
        where = f"{f.file}:{f.line}" if f.file else f"line {f.line}"
        lines.append(f"{where}: {f.code} [{f.severity}] {f.message}")
        if hints and f.code in RULES:
            lines.append(f"    fix: {RULES[f.code].hint} ({RULES[f.code].citation})")
    c = result.counts()
    zones = ", ".join(z.origin for z in result.zones)
    lines.append(f"{len(result.zones)} zone(s) [{zones}], {sum(len(z.records) for z in result.zones)} records: "
                 f"{c['error']} error(s), {c['warning']} warning(s), {c['info']} info"
                 + (f", {result.suppressed} suppressed" if result.suppressed else ""))
    return "\n".join(lines) + "\n"


def to_json(result: LintResult) -> str:
    doc = {
        "tool": "dns-zone-lint",
        "version": __version__,
        "zones": [{"origin": z.origin, "file": z.file, "records": len(z.records), "includes": z.includes} for z in result.zones],
        "summary": {**result.counts(), "suppressed": result.suppressed},
        "findings": [f.to_dict() for f in result.findings],
        "email_auth": result.email,
    }
    return json.dumps(doc, indent=2) + "\n"


def to_sarif(result: LintResult) -> str:
    used = sorted({f.code for f in result.findings} | set(RULES))
    index = {code: i for i, code in enumerate(used)}
    rules = [{
        "id": code,
        "name": RULES[code].title.title().replace(" ", "").replace("-", "").replace("'", ""),
        "shortDescription": {"text": RULES[code].title},
        "fullDescription": {"text": f"{RULES[code].title}. {RULES[code].hint}"},
        "help": {"text": f"{RULES[code].hint} Reference: {RULES[code].citation}."},
        "defaultConfiguration": {"level": SARIF_LEVEL[RULES[code].severity]},
        "properties": {"citation": RULES[code].citation, "category": RULES[code].category},
    } for code in used]
    results = []
    for f in result.findings:
        results.append({
            "ruleId": f.code,
            "ruleIndex": index[f.code],
            "level": SARIF_LEVEL[f.severity],
            "message": {"text": f.message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.file or "zone"},
                    "region": {"startLine": max(1, f.line)},
                },
                "logicalLocations": [{"name": f.name or f.zone, "kind": "resource"}],
            }],
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "dns-zone-lint",
                "version": __version__,
                "informationUri": "https://github.com/chasebuilds/dns-zone-lint",
                "rules": rules,
            }},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2) + "\n"
