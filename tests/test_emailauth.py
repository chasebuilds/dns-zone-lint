from __future__ import annotations

import base64

import pytest

from dnszonelint import emailauth as ea
from dnszonelint import lint_text
from dnszonelint.lint import build_knowledge
from dnszonelint.parser import parse_text
from dnszonelint.testing import fake_rsa_b64, fake_rsa_spki


def kb_from(*zones: str) -> ea.Knowledge:
    parsed = [parse_text(z) for z in zones]
    return build_knowledge(parsed)[0]


ZONE = """$TTL 60
$ORIGIN example.com.
@ SOA ns1 h 1 2h 1h 2w 1h
@ TXT "v=spf1 include:_a.example.com include:_b.example.com include:spf.vendor.example ~all"
@ MX 10 mail
mail A 192.0.2.1
_a TXT "v=spf1 a:mail.example.com mx include:_c.example.com -all"
_b TXT "v=spf1 ip4:192.0.2.0/24 exists:%{i}.rbl.example.net -all"
_c TXT "v=spf1 a mx:mail.example.com a:nohost.example.com -all"
"""


# ---------------------------------------------------------------- SPF parsing

def test_parse_spf_terms():
    r = ea.parse_spf("v=spf1 +a -mx:mail.example.com/24//64 ~ip4:192.0.2.0/24 ?ip6:2001:db8::/32 include:x.example.net redirect=y.example.net exp=e.example.com -all")
    assert not r.errors
    assert [(t.qualifier, t.name) for t in r.mechanisms] == [("+", "a"), ("-", "mx"), ("~", "ip4"), ("?", "ip6"), ("+", "include"), ("-", "all")]
    assert r.modifier("redirect").domain == "y.example.net"
    assert r.mechanisms[1].domain == "mail.example.com"


@pytest.mark.parametrize(("text", "fragment"), [
    ("spf1 -all", "v=spf1"),
    ("v=spf1 foo -all", "unknown mechanism"),
    ("v=spf1 ip4:300.0.0.1 -all", "bad ip4"),
    ("v=spf1 ip4:2001:db8::/32", "v6"),
    ("v=spf1 include -all", "needs a domain"),
    ("v=spf1 a/40 -all", "above 32"),
    ("v=spf1 a//200 -all", "above 128"),
    ("v=spf1 all:x", "no argument"),
    ("v=spf1 redirect=a.example.com redirect=b.example.com", "more than once"),
    ("v=spf1 include:%{z} -all", "bad macro"),
    ("v=spf1 include:bad..example -all", "invalid domain"),
    ("v=spf1 ptr/24 -all", "bad ptr"),
    ("v=spf1 include:_spf -all", "single label"),
])
def test_parse_spf_errors(text, fragment):
    errs = ea.parse_spf(text).errors
    assert any(fragment in e for e in errs), errs


def test_is_spf():
    assert ea.is_spf("v=spf1 -all") and ea.is_spf("V=SPF1") and not ea.is_spf("v=spf10 -all")


# ---------------------------------------------------------------- lookup counting

def test_lookup_count_nested_in_zone():
    kb = kb_from(ZONE)
    rep = ea.count_lookups("example.com", ea.parse_spf("v=spf1 include:_a.example.com include:_b.example.com include:spf.vendor.example ~all"), kb)
    # top: 3 includes; _a: a, mx, include; _b: exists (macro); _c: a, mx, a = 3+3+1+3 = 10
    assert rep.count == 10
    assert sorted(rep.unknown) == ["%{i}.rbl.example.net", "spf.vendor.example"]
    assert not rep.exact
    # bare "mx" in _a and bare "a" in _c target names with no MX / A; mail has A but no MX
    assert sorted(rep.voids) == ["_a.example.com", "_c.example.com", "mail.example.com", "nohost.example.com"]


def test_lookup_void_include_without_spf():
    kb = kb_from(ZONE)
    rep = ea.count_lookups("example.com", ea.parse_spf("v=spf1 include:nothing.example.com -all"), kb)
    assert rep.voids == ["nothing.example.com"] and rep.count == 1


def test_lookup_loop_detected():
    z = '$TTL 60\n$ORIGIN example.com.\n@ SOA ns1 h 1 2h 1h 2w 1h\n@ TXT "v=spf1 include:_x.example.com -all"\n_x TXT "v=spf1 include:example.com -all"\n'
    kb = kb_from(z)
    rep = ea.count_lookups("example.com", ea.parse_spf("v=spf1 include:_x.example.com -all"), kb)
    assert any("loop" in e for e in rep.errors)


def test_redirect_ignored_when_all_present():
    rep = ea.count_lookups("example.com", ea.parse_spf("v=spf1 -all redirect=other.example.net"), ea.Knowledge.empty())
    assert rep.count == 0
    rep = ea.count_lookups("example.com", ea.parse_spf("v=spf1 redirect=other.example.net"), ea.Knowledge.empty())
    assert rep.count == 1 and rep.unknown == ["other.example.net"]


def test_cross_zone_includes():
    other = '$TTL 60\n$ORIGIN example.net.\n@ SOA ns1 h 1 2h 1h 2w 1h\n_spf TXT "v=spf1 a mx ptr exists:x.example.net -all"\n'
    kb = kb_from(ZONE, other)
    rep = ea.count_lookups("example.com", ea.parse_spf("v=spf1 include:_spf.example.net -all"), kb)
    assert rep.count == 5 and rep.exact


def test_external_includes_still_count_one_each():
    rec = "v=spf1 " + " ".join(f"include:s{i}.vendor.example" for i in range(11)) + " -all"
    chunks = " ".join(f'"{rec[i:i + 200]}"' for i in range(0, len(rec), 200))
    res = lint_text("$TTL 60\n@ SOA ns1 h 1 2h 1h 2w 1h\n@ TXT " + chunks + "\n")
    f = next(f for f in res.findings if f.code == "SP004")
    assert "at least 11" in f.message and "unknown" in f.message


def test_ip_only_record_costs_nothing():
    rep = ea.count_lookups("example.com", ea.parse_spf("v=spf1 ip4:192.0.2.1 ip6:2001:db8::1 -all"), ea.Knowledge.empty())
    assert rep.count == 0 and rep.exact


# ---------------------------------------------------------------- DMARC

def test_parse_dmarc_ok():
    d = ea.parse_dmarc("v=DMARC1; p=quarantine; sp=reject; pct=50; rua=mailto:a@example.com,mailto:b@example.net!10m; fo=1:d; adkim=s")
    assert not d.errors and d.policy == "quarantine" and d.pct == 50
    assert d.report_uris() == ["mailto:a@example.com", "mailto:b@example.net!10m"]
    assert ea.mailto_domain("mailto:b@example.net!10m") == "example.net"


@pytest.mark.parametrize(("text", "fragment"), [
    ("p=none; v=DMARC1", "first tag"),
    ("v=DMARC1; rua=mailto:a@example.com", "'p' is missing"),
    ("v=DMARC1; p=block", "not none"),
    ("v=DMARC1; p=none; adkim=x", "must be r or s"),
    ("v=DMARC1; p=none; pct=150", "0..100"),
    ("v=DMARC1; p=none; fo=2", "colon list"),
    ("v=DMARC1; p=none; rua=dmarc@example.com", "not a valid"),
    ("v=DMARC1; p=none; p=reject", "more than once"),
    ("v=DMARC1; p=none; junk", "not tag=value"),
])
def test_parse_dmarc_errors(text, fragment):
    errs = ea.parse_dmarc(text).errors
    assert any(fragment in e for e in errs), errs


def test_dmarc_unknown_tag_is_warning_only():
    d = ea.parse_dmarc("v=DMARC1; p=none; zz=1")
    assert not d.errors and d.warnings


def test_dmarc_lookalike_flagged():
    res = lint_text('$TTL 60\n@ SOA ns1 h 1 2h 1h 2w 1h\n_dmarc TXT "v=DMARC; p=reject"\n')
    assert {"DM001", "DM003"} <= {f.code for f in res.findings}


def test_two_dmarc_records():
    res = lint_text('$TTL 60\n@ SOA ns1 h 1 2h 1h 2w 1h\n_dmarc TXT "v=DMARC1; p=reject"\n_dmarc TXT "v=DMARC1; p=none"\n')
    assert any(f.code == "DM003" and "2 DMARC" in f.message for f in res.findings)


# ---------------------------------------------------------------- DKIM

@pytest.mark.parametrize("bits", [512, 1024, 1536, 2048, 4096])
def test_dkim_key_bits(bits):
    d = ea.parse_dkim(f"v=DKIM1; k=rsa; p={fake_rsa_b64(bits, 5)}")
    assert not d.errors and d.key_bits == bits


def test_dkim_bare_rsapublickey_and_garbage():
    spki = fake_rsa_spki(1024, 1)
    inner = spki[spki.index(b"\x03") :]  # not exact, exercise the fallback path
    d = ea.parse_dkim("p=" + base64.b64encode(inner).decode())
    assert d.key_bits is not None
    d = ea.parse_dkim("v=DKIM1; p=" + base64.b64encode(b"\x00" * 200).decode())
    assert d.errors and d.key_bits == (200 - 38) * 8


@pytest.mark.parametrize(("text", "fragment"), [
    ("v=DKIM1; k=rsa", "'p'"),
    ("k=rsa; v=DKIM1; p=AAAA", "first tag"),
    ("v=DKIM2; p=AAAA", "must be DKIM1"),
    ("v=DKIM1; k=dsa; p=AAAA", "not rsa or ed25519"),
    ("v=DKIM1; p=***", "base64"),
    ("v=DKIM1; k=ed25519; p=AAAA", "expected 32"),
    ("v=DKIM1; p=AAAA; p=AAAA", "more than once"),
])
def test_dkim_errors(text, fragment):
    errs = ea.parse_dkim(text).errors
    assert any(fragment in e for e in errs), errs


def test_dkim_revoked_and_testing():
    assert ea.parse_dkim("v=DKIM1; p=").revoked
    assert ea.parse_dkim("v=DKIM1; t=s:y; p=").testing


# ---------------------------------------------------------------- MTA-STS / TLS-RPT

def test_mta_sts_and_tls_rpt():
    assert ea.parse_mta_sts("v=STSv1; id=20261204") == []
    assert ea.parse_mta_sts("v=STSv1; id=bad-id!")
    assert ea.parse_tls_rpt("v=TLSRPTv1; rua=mailto:t@example.com,https://reports.example.net/tls") == []
    assert ea.parse_tls_rpt("v=TLSRPTv1")
    assert ea.parse_tls_rpt("v=TLSRPTv1; rua=ftp://x")
