from __future__ import annotations

import pytest

from dnszonelint.names import is_absolute, make_absolute, split_labels, validate
from dnszonelint.parser import decode_string, generate_subst, lex, parse_file, parse_text, parse_ttl

from .conftest import CLEAN, EXAMPLES

# Adapted from the RFC 1035 section 5.3 example: same structure (SOA in parentheses,
# owner inheritance, MX with relative and absolute names, multi-homed host, comments),
# with the names and addresses swapped for RFC 2606 / RFC 5737 ones.
RFC1035_EXAMPLE = """@   IN  SOA     VENERA      Action\\.domains (
                                 20     ; SERIAL
                                 7200   ; REFRESH
                                 600    ; RETRY
                                 3600000; EXPIRE
                                 60)    ; MINIMUM

        NS      A.EXAMPLE.NET.
        NS      VENERA
        NS      VAXA
        MX      10      VENERA
        MX      20      VAXA

A       A       192.0.2.52

VENERA  A       192.0.2.22
        A       198.51.100.22

VAXA    A       192.0.2.23
        A       198.51.100.23
"""


def recs(text: str, origin: str = "example.com.", **kw):
    z = parse_text(text, origin, **kw)
    return z, z.records


def test_rfc1035_example():
    z, rs = recs(RFC1035_EXAMPLE, "EXAMPLE.ORG.")
    assert not z.errors
    assert z.origin == "example.org."
    soa = rs[0]
    assert soa.rtype == "SOA" and soa.data["serial"] == 20 and soa.data["minimum"] == 60
    assert soa.data["rname"] == "action\\.domains.example.org."
    assert soa.ttl == 60  # no $TTL: SOA takes its own minimum
    assert [r.rtype for r in rs].count("NS") == 3
    assert all(r.owner == "example.org." for r in rs[:6])
    venera = [r for r in rs if r.owner == "venera.example.org."]
    assert [r.data["address"] for r in venera] == ["192.0.2.22", "198.51.100.22"]
    assert venera[1].line == 17
    mx = [r for r in rs if r.rtype == "MX"]
    assert [(r.data["pref"], r.target) for r in mx] == [(10, "venera.example.org."), (20, "vaxa.example.org.")]


def test_clean_zone_parses():
    z, rs = recs(CLEAN)
    assert not z.errors
    assert len(rs) == 14
    assert rs[0].line == 2 and rs[-1].line == 15


def test_origin_and_relative_names():
    z, rs = recs("$TTL 60\n$ORIGIN sub.example.com.\nwww A 192.0.2.1\n$ORIGIN deeper\nx A 192.0.2.2\n@ A 192.0.2.3\nabs.example.net. A 192.0.2.4\n")
    assert [r.owner for r in rs] == ["www.sub.example.com.", "x.deeper.sub.example.com.", "deeper.sub.example.com.", "abs.example.net."]


def test_ttl_and_class_defaults_and_order():
    z, rs = recs("a 300 IN A 192.0.2.1\nb IN 1h A 192.0.2.2\nc A 192.0.2.3\n$TTL 1d\nd A 192.0.2.4\ne 2w1d CH A 192.0.2.5\nf A 192.0.2.6\n")
    assert [r.ttl for r in rs] == [300, 3600, 3600, 86400, 15 * 86400, 86400]
    assert [r.rclass for r in rs] == ["IN", "IN", "IN", "IN", "CH", "CH"]
    assert rs[2].ttl_explicit is False and rs[1].ttl_explicit is True


def test_parse_ttl_units():
    assert parse_ttl("1h30m") == 5400
    assert parse_ttl("1W") == 604800
    assert parse_ttl("abc") is None
    assert parse_ttl("10") == 10


def test_no_ttl_anywhere_is_error():
    z, rs = recs("www A 192.0.2.1\n")
    assert not rs and z.errors and z.errors[0].line == 1 and "TTL" in z.errors[0].message


def test_owner_inheritance_and_leading_whitespace():
    z, rs = recs("$TTL 60\nhost A 192.0.2.1\n  AAAA 2001:db8::1\n\tTXT \"hi\"\n")
    assert [r.owner for r in rs] == ["host.example.com."] * 3
    z, rs = recs("$TTL 60\n  A 192.0.2.1\n")
    assert z.errors and "inherit" in z.errors[0].message


def test_parentheses_and_comments_span_lines():
    z, rs = recs("$TTL 60\n@ SOA ns1 host ( ; open\n 1 ; serial\n 2h 1h\n 2w 1h ) ; close\nx TXT ( \"a\" ; c\n \"b\" )\n")
    assert not z.errors
    assert rs[0].data["refresh"] == 7200 and rs[1].data["strings"] == [b"a", b"b"]
    assert rs[1].line == 6


def test_quoted_strings_and_escapes():
    z, rs = recs('$TTL 60\nt TXT "semi;colon" "quote\\"q" "back\\\\slash" "dec\\065\\066" unquoted\n')
    assert not z.errors
    assert rs[0].data["strings"] == [b"semi;colon", b'quote"q', b"back\\slash", b"decAB", b"unquoted"]
    assert rs[0].rdata[1] == '"quote\\"q"'
    assert decode_string("\\255") == b"\xff"


def test_escaped_dot_in_name():
    assert split_labels("a\\.b.example.com.") == ["a\\.b", "example", "com"]
    assert is_absolute("a\\.") is False and is_absolute("a\\\\.") is True
    z, rs = recs("$TTL 60\na\\.b A 192.0.2.1\n")
    assert rs[0].owner == "a\\.b.example.com."


def test_name_validation():
    assert validate("a" * 64 + ".example.com.") is not None
    assert validate(".".join(["a" * 63] * 4) + ".") is not None
    assert validate("ok.example.com.") is None
    z, rs = recs("$TTL 60\n" + "x" * 70 + " A 192.0.2.1\n")
    assert z.errors and z.errors[0].line == 2


def test_make_absolute():
    assert make_absolute("@", "example.com.") == "example.com."
    assert make_absolute("www", ".") == "www."


@pytest.mark.parametrize(("line", "rtype", "check"), [
    ("x SRV 10 5 5060 sip.example.com.", "SRV", lambda r: r.data["port"] == 5060),
    ("x CAA 0 issue \"ca.example.net\"", "CAA", lambda r: r.data["tag"] == "issue"),
    ("x PTR host.example.com.", "PTR", lambda r: r.target == "host.example.com."),
    ("x DS 12345 13 2 ( 49FD46E6C4B45C55D4AC69CBD3CD3440 9B8C2AB3AE6B7A0E8C28F5C8D5A9E2F1 )", "DS", lambda r: len(r.rdata[3]) == 64),
    ("x DNSKEY 257 3 13 ( mdsswUyr3DPW132mOi8V9xESWE8jTo0d xCjjnopKl+GqJxpVXckHAeF+KkxLbxIL fDLUT0rAK9iUzy1L53eKGQ== )", "DNSKEY", lambda r: r.data["flags"] == 257),
    ("_443._tcp.x TLSA 3 1 1 0C72AC70B745AC19998811B131D662C9AC69DBDBE7CB23E5B514B56664C5D3D6", "TLSA", lambda r: r.data["mtype"] == 1),
    ("x SVCB 1 . alpn=h2,h3 port=8443 ipv4hint=192.0.2.1", "SVCB", lambda r: "port=8443" in r.data["params"]),
    ("x HTTPS 0 www.example.com.", "HTTPS", lambda r: r.data["priority"] == 0),
    ("x HTTPS 1 . alpn=\"h2\"", "HTTPS", lambda r: r.data["params"] == ["alpn=h2"]),
    ("x SPF \"v=spf1 -all\"", "SPF", lambda r: r.text == "v=spf1 -all"),
    ("x AAAA 2001:DB8:0:0::1", "AAAA", lambda r: r.data["address"] == "2001:db8::1"),
    ("x TYPE65534 \\# 3 ABCDEF", "TYPE65534", lambda r: r.rdata == ("\\#", "3", "ABCDEF")),
    ("x HINFO \"PC\" \"OS\"", "HINFO", lambda r: r.rdata == ('"PC"', '"OS"')),
])
def test_record_types(line, rtype, check):
    z, rs = recs("$TTL 60\n" + line + "\n")
    assert not z.errors, z.errors
    assert rs[0].rtype == rtype and check(rs[0])


@pytest.mark.parametrize("line", [
    "x A 192.0.2.256", "x A 192.0.2.1 extra", "x AAAA 192.0.2.1", "x MX mail", "x MX 70000 mail",
    "x SOA a b 1 2 3", "x SRV 1 2 mail", "x CAA 0 \"issue\" x", "x DS 1 2 3 XYZ", "x DNSKEY 257 3 13 !!!",
    "x TLSA 3 1 1 ABCD", "x SVCB 0 . alpn=h2", "x SVCB 1 . bogus=1", "x TXT", "x FOO bar",
    "x TXT \"" + "a" * 256 + "\"", "x CNAME \"quoted\"", "x 9999999999 A 192.0.2.1", "x TXT \"\\999\"",
])
def test_bad_rdata_gives_line_numbered_error(line):
    z, rs = recs("$TTL 60\nok A 192.0.2.1\n" + line + "\nok2 A 192.0.2.2\n")
    assert z.errors, line
    assert z.errors[0].line == 3
    assert [r.owner for r in rs] == ["ok.example.com.", "ok2.example.com."]


def test_lexer_errors():
    errs = []
    lex('a TXT "open\nb A 1 )\nc ( A\n', errs)
    msgs = [(e.line, e.message) for e in errs]
    assert (1, "unterminated quoted string") in msgs
    assert (2, "unbalanced ')'") in msgs
    assert any(m.startswith("unclosed") and ln == 3 for ln, m in msgs)


def test_generate():
    z, rs = recs("$TTL 60\n$GENERATE 1-3 host-$ A 192.0.2.$\n$GENERATE 0-4/2 r${10,3,x} CNAME t$.example.net.\n$GENERATE 1-1 lit\\$x TXT \"n$\"\n")
    assert not z.errors
    assert [r.owner for r in rs[:3]] == ["host-1.example.com.", "host-2.example.com.", "host-3.example.com."]
    assert rs[2].data["address"] == "192.0.2.3"
    assert [r.owner for r in rs[3:6]] == ["r00a.example.com.", "r00c.example.com.", "r00e.example.com."]
    assert rs[5].target == "t4.example.net."
    assert rs[6].owner == "lit$x.example.com." and rs[6].text == "n1"
    assert all(r.line == 2 for r in rs[:3])
    assert generate_subst("a$$b", 5) == "a$b"


@pytest.mark.parametrize("line", ["$GENERATE 5-1 h$ A 192.0.2.$", "$GENERATE 1-99999 h$ A 192.0.2.1", "$GENERATE 1-2 h$ SOA a b 1 2 3 4 5",
                                  "$GENERATE x h A 1", "$GENERATE 1-2 h${0,2,q} A 192.0.2.1", "$GENERATE 1-2 h$ A"])
def test_generate_errors(line):
    z, _ = recs("$TTL 60\n" + line + "\n")
    assert z.errors and z.errors[0].line == 2


def test_include_and_sandbox(tmp_path):
    (tmp_path / "inc").mkdir()
    (tmp_path / "inc" / "a.inc").write_text("host A 192.0.2.1\n$INCLUDE inc/b.inc\n")
    (tmp_path / "inc" / "b.inc").write_text("deep TXT \"x\"\n")
    (tmp_path / "loop.inc").write_text("$INCLUDE loop.inc\n")
    (tmp_path.parent / "outside.inc").write_text("evil A 192.0.2.66\n")
    zone = tmp_path / "example.com.zone"
    zone.write_text("$TTL 60\n@ SOA ns host 1 2h 1h 2w 1h\n$INCLUDE inc/a.inc sub\nafter A 192.0.2.9\n"
                    "$INCLUDE ../outside.inc\n$INCLUDE loop.inc\n$INCLUDE missing.inc\n")
    z = parse_file(zone)
    owners = [r.owner for r in z.records]
    assert "host.sub.example.com." in owners and "deep.sub.example.com." in owners
    assert "after.example.com." in owners  # origin reverts after the include
    assert "evil.example.com." not in owners and "evil.sub.example.com." not in owners
    msgs = [(e.file, e.line, e.message) for e in z.errors]
    assert any("escapes" in m and ln == 5 for _, ln, m in msgs)
    assert any("loop" in m for _, _, m in msgs)
    assert any("not found" in m and ln == 7 for _, ln, m in msgs)
    inc = next(r for r in z.records if r.owner == "host.sub.example.com.")
    assert inc.file == "inc/a.inc" and inc.line == 1
    assert z.includes[:2] == ["inc/a.inc", "inc/b.inc"]


def test_include_refused_without_file():
    z, _ = recs("$INCLUDE something.inc\n")
    assert z.errors and "zone file" in z.errors[0].message


def test_origin_from_filename_and_leading_origin(tmp_path):
    p = tmp_path / "db.example.org"
    p.write_text("$TTL 60\n@ SOA ns host 1 2h 1h 2w 1h\n")
    assert parse_file(p).origin == "example.org."
    q = tmp_path / "whatever"
    q.write_text("; comment\n$ORIGIN example.net.\n$TTL 60\n@ SOA ns host 1 2h 1h 2w 1h\n")
    assert parse_file(q).origin == "example.net."
    assert parse_file(tmp_path / "nope.zone").errors


def test_suppression_comments():
    z, rs = recs("$TTL 60\n; dnslint: disable-file=DZ011\na A 192.0.2.1 ; dnslint: disable=DZ012, DZ010\n")
    assert rs[0].disabled == {"DZ012", "DZ010"}
    assert z.file_disabled[""] == {"DZ011"}


def test_examples_parse_cleanly():
    for p in EXAMPLES.glob("*.zone"):
        z = parse_file(p)
        assert not z.errors, (p, z.errors)
        assert z.records
