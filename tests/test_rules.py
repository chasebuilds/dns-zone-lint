"""Positive and negative fixture for every rule."""

from __future__ import annotations

import pytest

from dnszonelint import lint_text
from dnszonelint.rules import RULES, takeover_suffix
from dnszonelint.testing import dkim_txt

from .conftest import CLEAN

SPF = '"v=spf1 mx -all"'
DMARC = '"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"'


def spf(text: str):
    return lambda z: z.replace(SPF, f'"{text}"')


def dmarc(text: str):
    return lambda z: z.replace(DMARC, f'"{text}"')


def drop(line_start: str):
    return lambda z: "\n".join(ln for ln in z.splitlines() if not ln.startswith(line_start)) + "\n"


def sub(old: str, new: str):
    return lambda z: z.replace(old, new)


A11 = "v=spf1 " + " ".join(["a:mail.example.com"] * 11) + " -all"
A10 = "v=spf1 " + " ".join(["a:mail.example.com"] * 9) + " mx -all"
AUTH = '$TTL 60\n$ORIGIN example.net.\n@ SOA ns1 h 1 2h 1h 2w 1h\nexample.com._report._dmarc TXT "v=DMARC1"\n'

# code -> (bad, good, extra zones for the good case)
CASES = {
    "DZ000": ("broken A 192.0.2.999\n", "fine A 192.0.2.99\n", None),
    "DZ001": ("@ CNAME other.example.net.\n", "alias CNAME other.example.net.\n", None),
    "DZ002": ("www CNAME other.example.net.\n", "web CNAME other.example.net.\n", None),
    "DZ003": ("@ MX 20 mx2\nmx2 CNAME mail\n", "@ MX 20 mx2\nmx2 A 192.0.2.26\n", None),
    "DZ004": ("@ MX 20 mail3\n", "@ MX 20 mail3\nmail3 AAAA 2001:db8::25\n", None),
    "DZ005": ("sub NS ns1.sub\nsub NS ns2.example.net.\n", "sub NS ns1.sub\nsub NS ns2.example.net.\nns1.sub A 192.0.2.50\n", None),
    "DZ006": (drop("@ IN SOA"), "", None),
    "DZ007": (sub("2026120401", "2026023001"), sub("2026120401", "2026022801"), None),
    "DZ008": (sub("7200 900", "7200 9000"), sub("7200 900", "7200 1800"), None),
    "DZ009": (drop("@ IN NS ns2"), "", None),
    "DZ010": ("ttl 300 A 192.0.2.60\nttl 600 A 192.0.2.61\n", "ttl 300 A 192.0.2.60\nttl 300 A 192.0.2.61\n", None),
    "DZ011": ("fast 5 A 192.0.2.62\n", "fast 300 A 192.0.2.62\n", None),
    "DZ012": ("dup A 192.0.2.63\ndup A 192.0.2.63\n", "dup A 192.0.2.63\ndup A 192.0.2.64\n", None),
    "DZ013": ("*.apps CNAME lb.example.net.\n", "x.apps CNAME lb.example.net.\n", None),
    "DZ014": ("host.example.org. A 192.0.2.64\n", "host A 192.0.2.64\n", None),
    "DZ015": ("web CNAME www.example.com\n", "web CNAME www.example.com.\n", None),
    "DZ016": ("sub NS ns.example.net.\n", "sub NS ns1.example.net.\nsub NS ns2.example.net.\n", None),
    "DZ017": ("sub NS ns1.example.net.\nsub NS ns2.example.net.\nhost.sub A 192.0.2.70\n",
              "sub NS ns1.example.net.\nsub NS ns2.example.net.\nsub DS 1 13 2 49FD46E6C4B45C55D4AC69CBD3CD34409B8C2AB3AE6B7A0E8C28F5C8D5A9E2F1\n", None),
    "DZ018": ("blog CNAME example-blog.azurewebsites.net.\n", "blog CNAME blog-host.example.net.\n", None),
    "DZ019": ("a1 CNAME a2\na2 CNAME www\n", "a1 CNAME www\n", None),
    "DZ020": ("@ MX 0 .\n", "nomail MX 0 .\n", None),
    "SP001": ('@ TXT "v=spf1 -all"\n', '@ TXT "site-verification=abc123"\n', None),
    "SP002": (spf("v=spf1 mx +all"), spf("v=spf1 mx ~all"), None),
    "SP003": (spf("v=spf1 mx ptr -all"), spf("v=spf1 mx a -all"), None),
    "SP004": (spf(A11), spf(A10), None),
    "SP005": (spf("v=spf1 include:missing.example.com -all"),
              lambda z: spf("v=spf1 include:_spf.example.com -all")(z) + '_spf TXT "v=spf1 ip4:192.0.2.0/24 -all"\n', None),
    "SP006": ('@ SPF "v=spf1 -all"\n', "", None),
    "SP007": (spf("v=spf1 mx foo -all"), spf("v=spf1 mx ip4:192.0.2.0/24 -all"), None),
    "SP008": (spf("v=spf1 mx"), spf("v=spf1 mx redirect=_spf.example.net"), None),
    "DM001": (drop("_dmarc"), "", None),
    "DM002": (dmarc("v=DMARC1; p=none"), dmarc("v=DMARC1; p=none; rua=mailto:dmarc@example.com"), None),
    "DM003": (dmarc("v=DMARC1; p=maybe"), dmarc("v=DMARC1; p=quarantine; adkim=s"), None),
    "DM004": (dmarc("v=DMARC1; p=reject; pct=25"), dmarc("v=DMARC1; p=reject; pct=100"), None),
    "DM005": (dmarc("v=DMARC1; p=reject; rua=mailto:d@example.net"), dmarc("v=DMARC1; p=reject; rua=mailto:d@example.net"), [AUTH]),
    "DK001": (f"s1._domainkey TXT {dkim_txt(1024, 1)}\n", f"s1._domainkey TXT {dkim_txt(2048, 1)}\n", None),
    "DK002": (f"s1._domainkey TXT {dkim_txt(2048, 2, 't=y; ')}\n", f"s1._domainkey TXT {dkim_txt(2048, 2, 't=s; ')}\n", None),
    "DK003": ('s1._domainkey TXT "v=DKIM1; k=dsa; p=AAAA"\n', 's1._domainkey TXT "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="\n', None),
    "CA001": ('@ CAA 0 iodef "security@example.com"\n', '@ CAA 0 iodef "mailto:security@example.com"\n@ CAA 0 issue "ca.example.net; account=42"\n', None),
    "MS001": (drop("_mta-sts"), "", None),
    "MS002": (drop("_smtp._tls"), "", None),
}


def apply(change, base: str = CLEAN) -> str:
    return change(base) if callable(change) else base + change


def codes(text: str, extra=None) -> set[str]:
    return {f.code for f in lint_text(text, extra=extra).findings}


def test_clean_zone_has_no_findings():
    res = lint_text(CLEAN)
    assert res.findings == [], [(f.code, f.message) for f in res.findings]


def test_every_rule_has_a_fixture():
    assert set(CASES) == set(RULES)
    assert len(RULES) >= 30


@pytest.mark.parametrize("code", sorted(CASES))
def test_rule_positive(code):
    bad, _, _ = CASES[code]
    assert code in codes(apply(bad))


@pytest.mark.parametrize("code", sorted(CASES))
def test_rule_negative(code):
    _, good, extra = CASES[code]
    found = codes(apply(good), extra)
    assert code not in found


@pytest.mark.parametrize("code", sorted(CASES))
def test_rule_metadata(code):
    r = RULES[code]
    assert r.severity in ("error", "warning", "info")
    assert r.citation and r.hint and r.title
    assert "RFC" in r.citation or "community" in r.citation


def test_dkim_severity_by_size():
    sev = {f.code: f.severity for f in lint_text(CLEAN + f"s1._domainkey TXT {dkim_txt(512, 3)}\n").findings}
    assert sev["DK001"] == "error"
    sev = {f.code: f.severity for f in lint_text(CLEAN + f"s1._domainkey TXT {dkim_txt(1536, 3)}\n").findings}
    assert sev["DK001"] == "warning"


def test_spf_all_severities():
    assert {f.severity for f in lint_text(spf("v=spf1 mx +all")(CLEAN)).findings if f.code == "SP002"} == {"error"}
    assert {f.severity for f in lint_text(spf("v=spf1 mx ?all")(CLEAN)).findings if f.code == "SP002"} == {"warning"}


def test_cname_loop_is_error():
    fs = [f for f in lint_text(CLEAN + "l1 CNAME l2\nl2 CNAME l1\n").findings if f.code == "DZ019"]
    assert len(fs) == 1 and fs[0].severity == "error" and "loop" in fs[0].message


def test_trailing_dot_heuristic_edges():
    assert "DZ015" not in codes(CLEAN + "*.dev CNAME www\napi.test A 192.0.2.5\nhost.app A 192.0.2.6\n")
    assert "DZ015" in codes(CLEAN + "mx2.example.com A 192.0.2.5\n")
    assert "DZ015" in codes(CLEAN + "@ MX 20 mail.example.net\n")


def test_takeover_suffixes():
    assert takeover_suffix("x.herokuapp.com.") == "herokuapp.com"
    assert takeover_suffix("bucket.s3-website-us-east-1.amazonaws.com.") == "s3 website endpoint"
    assert takeover_suffix("bucket.s3-website.eu-west-1.amazonaws.com.") == "s3 website endpoint"
    assert takeover_suffix("herokuapp.com.example.net.") is None
    assert takeover_suffix("www.example.net.") is None


def test_glue_for_sibling_delegation_is_not_occluded():
    z = CLEAN + "a NS ns.b\na NS ns2.b\nb NS ns.b\nb NS ns2.b\nns.b A 192.0.2.80\nns2.b A 192.0.2.81\n"
    assert not {"DZ005", "DZ017"} & codes(z)


def test_inline_and_file_suppression():
    z = CLEAN + "dup A 192.0.2.63\ndup A 192.0.2.63 ; dnslint: disable=DZ012\n"
    res = lint_text(z)
    assert "DZ012" not in {f.code for f in res.findings} and res.suppressed == 1
    res = lint_text("; dnslint: disable-file=DM001,MS001\n" + drop("_dmarc")(drop("_mta-sts")(CLEAN)))
    assert not {"DM001", "MS001"} & {f.code for f in res.findings}
    res = lint_text(drop("_dmarc")(CLEAN), disable={"dm001"})
    assert res.findings == []


def test_findings_have_lines_and_sort():
    res = lint_text(CLEAN + "dup A 192.0.2.63\ndup A 192.0.2.63\n")
    f = next(f for f in res.findings if f.code == "DZ012")
    assert f.line == 17 and f.name == "dup.example.com."
