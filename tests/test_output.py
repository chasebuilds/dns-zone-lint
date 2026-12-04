from __future__ import annotations

import json
import re

from dnszonelint import lint_paths, lint_text
from dnszonelint.html_report import to_html
from dnszonelint.output import to_json, to_sarif, to_text
from dnszonelint.rules import RULES

from .conftest import CLEAN, EXAMPLES


def example_result():
    return lint_paths([EXAMPLES / "example.com.zone", EXAMPLES / "example.net.zone"])


def test_sarif_shape():
    res = example_result()
    doc = json.loads(to_sarif(res))
    assert doc["version"] == "2.1.0" and "sarif-2.1.0" in doc["$schema"]
    run = doc["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "dns-zone-lint" and driver["version"]
    ids = [r["id"] for r in driver["rules"]]
    assert len(ids) == len(set(ids)) and set(RULES) <= set(ids)
    for r in driver["rules"]:
        assert r["shortDescription"]["text"] and r["help"]["text"]
        assert r["defaultConfiguration"]["level"] in ("error", "warning", "note")
    assert len(run["results"]) == len(res.findings) > 0
    for item in run["results"]:
        assert item["level"] in ("error", "warning", "note")
        assert ids[item["ruleIndex"]] == item["ruleId"]
        loc = item["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"].endswith((".zone", ".inc"))
        assert loc["region"]["startLine"] >= 1
        assert item["message"]["text"]


def test_json_output():
    doc = json.loads(to_json(example_result()))
    assert doc["summary"]["error"] > 0
    f = doc["findings"][0]
    assert {"code", "severity", "message", "file", "line", "citation", "hint"} <= set(f)
    assert doc["email_auth"]["example.com."]["spf"]["unknown"] == ["spf.mailer.example"]
    assert doc["zones"][0]["includes"] == ["includes/office.inc"]


def test_text_output():
    out = to_text(lint_text(CLEAN + "dup A 192.0.2.9\ndup A 192.0.2.9\n"))
    assert re.search(r"zone\.txt:17: DZ012 \[warning\]", out)
    assert "fix:" in out and "RFC 2181 5" in out
    assert "0 error(s), 1 warning(s)" in out
    assert "fix:" not in to_text(lint_text(CLEAN + "dup A 192.0.2.9\ndup A 192.0.2.9\n"), hints=False)


def test_html_report_is_self_contained_and_escaped():
    res = lint_text(CLEAN + 'x TXT "</script><img src=x onerror=alert(1)>"\n')
    html = to_html(res)
    assert html.startswith("<!doctype html>")
    assert "</script><img" not in html  # data block escapes </
    assert not re.search(r"""(src|href)=["']https?://""", html)  # no external requests
    assert "backdrop-filter" in html and 'data-view="tree"' in html and "Email auth" in html
    assert "prefers-color-scheme: dark" in html


def test_html_example_has_tree_and_email_card():
    html = to_html(example_result())
    for needle in ("buildTree", "authCard", "office", "sel2048", "spf.mailer.example"):
        assert needle in html
