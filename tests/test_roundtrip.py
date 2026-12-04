"""parse -> canonical text -> parse gives the same records."""

from __future__ import annotations

import pytest

from dnszonelint.parser import parse_file, parse_text, serialize

from .conftest import CLEAN, EXAMPLES
from .test_parser import RFC1035_EXAMPLE

EXTRA = """$TTL 1h
$ORIGIN example.org.
@ SOA ns1 h\\.master 2026120401 2h 30m 2w 1h
@ NS ns1
weird\\.label A 192.0.2.1
txt TXT "a\\"b" "c\\\\d" "\\000\\255" "utf8 caf\\195\\169"
caa CAA 128 issue "ca.example.net; validationmethods=dns-01"
_443._tcp TLSA 3 1 1 0c72ac70b745ac19998811b131d662c9ac69dbdbe7cb23e5b514b56664c5d3d6
svc HTTPS 1 . alpn=h2,h3 ipv6hint=2001:db8::1
srv._tcp SRV 0 0 0 .
gen TYPE65280 \\# 0
$GENERATE 1-3 g$ CNAME t${1,2,d}
"""


def keys(zone):
    return [r.key() for r in zone.records]


@pytest.mark.parametrize("text,origin", [(CLEAN, "example.com."), (RFC1035_EXAMPLE, "example.org."), (EXTRA, None)])
def test_roundtrip_text(text, origin):
    z1 = parse_text(text, origin)
    assert not z1.errors, z1.errors
    canon = serialize(z1)
    z2 = parse_text(canon, None)
    assert not z2.errors, z2.errors
    assert keys(z1) == keys(z2)
    assert serialize(z2) == canon  # canonical form is a fixed point


def test_roundtrip_examples():
    for p in EXAMPLES.glob("*.zone"):
        z1 = parse_file(p)
        z2 = parse_text(serialize(z1), None)
        assert keys(z1) == keys(z2)


def test_roundtrip_generated_corpus():
    from eval.gen_corpus import make_corpus

    for item in make_corpus(40, seed=3):
        z1 = parse_text(item["text"], item["origin"])
        z2 = parse_text(serialize(z1), None)
        assert keys(z1) == keys(z2), item["origin"]
