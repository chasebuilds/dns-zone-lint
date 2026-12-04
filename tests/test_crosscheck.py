"""Optional cross-check of record parsing against dnspython. Skipped when it is not installed."""

from __future__ import annotations

import pytest

from dnszonelint.names import is_subdomain
from dnszonelint.parser import parse_file, parse_text

from .conftest import CLEAN, EXAMPLES
from .test_parser import RFC1035_EXAMPLE

pytest.importorskip("dns.zone")
import dns.exception  # noqa: E402
import dns.rdatatype  # noqa: E402
import dns.zone  # noqa: E402

# dnspython has no $GENERATE in from_text in all versions and resolves $INCLUDE itself,
# so the cross-check uses the canonical, include-free form of each zone.
TYPES = {"A", "AAAA", "NS", "CNAME", "MX", "TXT", "SOA", "SRV", "CAA", "PTR", "DS", "TLSA"}


def ours(zone):
    # dnspython stores RRsets as sets, so exact duplicates collapse; compare as sets too.
    return sorted({(r.owner, r.ttl, r.rtype, _norm(r.rtype, " ".join(r.rdata))) for r in zone.records
                   if r.rtype in TYPES and is_subdomain(r.owner, zone.origin)})  # dnspython drops out-of-zone names


def theirs(text: str, origin: str):
    z = dns.zone.from_text(text, origin=origin, relativize=False, check_origin=False)
    out = []
    for name, node in z.nodes.items():
        for rds in node.rdatasets:
            rtype = dns.rdatatype.to_text(rds.rdtype)
            if rtype not in TYPES:
                continue
            for rd in rds:
                out.append((name.to_text().lower(), rds.ttl, rtype, _norm(rtype, rd.to_text())))
    return sorted(set(out))


def _norm(rtype: str, s: str) -> str:
    s = s.lower()
    if rtype in ("DS", "TLSA"):
        parts = s.split()
        return " ".join(parts[:3] + ["".join(parts[3:])])
    return s


def _corpus():
    from eval.gen_corpus import make_corpus

    texts = [(CLEAN, "example.com."), (RFC1035_EXAMPLE, "example.org.")]
    texts += [(p.read_text(encoding="utf-8"), None) for p in EXAMPLES.glob("*.zone")]
    texts += [(c["text"], c["origin"]) for c in make_corpus(30, seed=5) if not c["labels"] & {"DZ000"}]
    return texts


def test_records_match_dnspython():
    checked = 0
    for text, origin in _corpus():
        z = parse_text(text, origin)
        if z.errors or z.includes:
            continue
        canon = "\n".join(r.to_text() for r in z.records if r.rtype in TYPES) + "\n"
        try:
            expected = theirs(canon, z.origin)
        except dns.exception.DNSException:
            continue  # dnspython is stricter about out-of-zone names and some rdata
        assert ours(z) == expected
        checked += 1
    assert checked >= 10


def test_example_files_match_dnspython():
    z = parse_file(EXAMPLES / "example.net.zone")
    text = (EXAMPLES / "example.net.zone").read_text(encoding="utf-8")
    assert ours(z) == theirs(text, "example.net.")
