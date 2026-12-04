"""Generate a labeled synthetic corpus of zone files with injected faults.

Every zone starts from a randomized clean base (which must lint clean), then gets
zero to three faults. Each fault carries the rule codes a correct linter should
report. Some faults are deliberately hard (for example a missing trailing dot on
a name under a TLD the heuristic does not know), and some zones carry only
"hard negatives": legal constructs that look a little like faults.

Names are RFC 2606 / RFC 6761 only; addresses are RFC 5737 / RFC 3849 ranges.
"""

from __future__ import annotations

import random
import re
from collections.abc import Callable
from dataclasses import dataclass, field

from dnszonelint.testing import dkim_txt

WORDS = ["alpha", "birch", "cedar", "delta", "ember", "fjord", "grove", "harbor", "iris", "juniper", "kestrel", "lumen",
         "maple", "nova", "orbit", "pine", "quartz", "river", "summit", "tundra"]
HOSTS = ["www", "api", "app", "cdn", "git", "vpn", "portal", "status", "shop", "docs", "wiki", "files", "auth", "beta"]
TAKEOVER = ["azurewebsites.net", "cloudapp.net", "herokuapp.com", "github.io", "trafficmanager.net",
            "s3-website-us-east-1.amazonaws.com", "netlify.app", "ghost.io"]


@dataclass
class Draft:
    apex: str  # with trailing dot
    lines: list[str] = field(default_factory=list)
    labels: set[str] = field(default_factory=set)
    faults: list[str] = field(default_factory=list)
    n: int = 0

    @property
    def bare(self) -> str:
        return self.apex.rstrip(".")

    def name(self, stem: str) -> str:
        self.n += 1
        return f"z{stem}{self.n}"

    def drop(self, prefix: str) -> None:
        self.lines = [ln for ln in self.lines if not ln.startswith(prefix)]

    def replace(self, old: str, new: str) -> None:
        self.lines = [ln.replace(old, new) for ln in self.lines]


def ip4(rng: random.Random) -> str:
    return f"{rng.choice(['192.0.2', '198.51.100', '203.0.113'])}.{rng.randint(1, 254)}"


def ip6(rng: random.Random) -> str:
    return f"2001:db8:{rng.randint(1, 0xffff):x}::{rng.randint(1, 0xffff):x}"


def base_zone(rng: random.Random, idx: int) -> Draft:
    apex = f"{rng.choice(WORDS)}{idx}.example.{rng.choice(['com', 'net', 'org'])}."
    d = Draft(apex)
    bare = d.bare
    if rng.random() < 0.5:
        d.lines.append(f"$ORIGIN {apex}")
    d.lines.append(f"$TTL {rng.choice(['3600', '1h', '300', '86400', '1d', '2h'])}")
    serial = f"2026{rng.randint(1, 12):02d}{rng.randint(1, 28):02d}{rng.randint(0, 99):02d}"
    refresh, retry = rng.choice([(3600, 900), (7200, 1800), (14400, 3600), (43200, 7200)])
    expire, minimum = rng.choice([1209600, 604800, 2419200]), rng.choice([300, 900, 3600])
    if rng.random() < 0.5:
        d.lines.append(f"@ IN SOA ns1 hostmaster ( {serial} ; serial\n    {refresh} {retry} {expire} {minimum} )")
    else:
        d.lines.append(f"@ SOA ns1.{apex} hostmaster.{apex} {serial} {refresh} {retry} {expire} {minimum}")
    ns2_internal = rng.random() < 0.6
    ind = rng.choice(["  ", "\t", "@ "])
    d.lines.append(f"{ind}IN NS ns1")
    d.lines.append(f"{ind}IN NS " + ("ns2" if ns2_internal else f"ns{rng.randint(1, 9)}.example.net."))
    d.lines.append(f"{ind}IN MX 10 mail")
    if rng.random() < 0.6:
        d.lines.append(f"{ind}IN A {ip4(rng)}")
    spf_kind = rng.randrange(3)
    if spf_kind == 0:
        d.lines.append(f'{ind}IN TXT "v=spf1 mx ip4:{ip4(rng)} {rng.choice(["-all", "~all"])}"')
    elif spf_kind == 1:
        d.lines.append(f'{ind}IN TXT "v=spf1 mx include:_spf.{bare} -all"')
        d.lines.append(f'_spf IN TXT "v=spf1 ip4:{ip4(rng)} ip6:2001:db8::/32 -all"')
    else:
        d.lines.append(f'{ind}IN TXT "v=spf1 mx include:spf.provider{idx}.example ~all"')
    if rng.random() < 0.5:
        d.lines.append('@ CAA 0 issue "ca.example.net"')
    d.lines.append(f"ns1 A {ip4(rng)}")
    if ns2_internal:
        d.lines.append(f"ns2 A {ip4(rng)}")
        if rng.random() < 0.5:
            d.lines.append(f"ns2 AAAA {ip6(rng)}")
    d.lines.append(f"mail {rng.choice(['', '3600 ', 'IN '])}A {ip4(rng)}")
    hosts = rng.sample(HOSTS, rng.randint(2, 7))
    for i, h in enumerate(hosts):
        r = rng.random()
        if r < 0.65 or i == 0:
            d.lines.append(f"{h} A {ip4(rng)}")
            if rng.random() < 0.4:
                d.lines.append(f"  AAAA {ip6(rng)}")
        elif r < 0.85:
            d.lines.append(f"{h} CNAME {hosts[0]}")
        else:
            d.lines.append(f"{h} CNAME {h}-edge.example.net.")
    if rng.random() < 0.3:
        d.lines.append(f"_sip._tcp SRV 10 5 5060 {hosts[0]}")
    if rng.random() < 0.2:
        d.lines.append(f"_443._tcp.{hosts[0]} TLSA 3 1 1 {''.join(rng.choice('0123456789ABCDEF') for _ in range(64))}")
    if rng.random() < 0.3:
        d.lines.append(f"$GENERATE 1-{rng.randint(2, 6)} dyn-$ A 198.51.100.$")
    d.lines.append(f'_dmarc TXT "v=DMARC1; p={rng.choice(["quarantine", "reject"])}; rua=mailto:dmarc@{bare}"')
    d.lines.append(f'_mta-sts TXT "v=STSv1; id=2026{rng.randint(1000, 9999)}"')
    d.lines.append(f'_smtp._tls TXT "v=TLSRPTv1; rua=mailto:tlsrpt@{bare}"')
    if rng.random() < 0.8:
        d.lines.append(f"s{rng.randint(1, 9)}._domainkey TXT {dkim_txt(2048, idx)}")
    else:
        d.lines.append('ed1._domainkey TXT "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="')
    return d


# ---------------------------------------------------------------- faults
# Each fault: (name, group, function(draft, rng) -> set of expected codes)

Fault = Callable[[Draft, random.Random], set[str]]
FAULTS: list[tuple[str, str, Fault]] = []


def fault(name: str, group: str = ""):
    def deco(fn: Fault) -> Fault:
        FAULTS.append((name, group or name, fn))
        return fn
    return deco


def _set_spf(d: Draft, text: str) -> None:
    d.lines = [ln for ln in d.lines if not _apex_spf(ln)]
    d.lines.append(f'@ TXT "{text}"')


def _apex_spf(line: str) -> bool:
    return "TXT" in line and "v=spf1" in line and not line.startswith("_")


@fault("syntax-error")
def f_syntax(d, rng):
    d.lines.append(rng.choice([f"{d.name('bad')} A 192.0.2.300", f"{d.name('bad')} MX mail", f"{d.name('bad')} TXT ( \"open\"",
                               f"{d.name('bad')} BOGUS 1"]))
    return {"DZ000"}


@fault("cname-apex")
def f_cname_apex(d, rng):
    d.lines.append("@ CNAME lb.example.net.")
    return {"DZ001", "DZ002"}


@fault("cname-and-data")
def f_cname_data(d, rng):
    n = d.name("both")
    d.lines += [f"{n} A {ip4(rng)}", f"{n} CNAME other.example.net."]
    return {"DZ002"}


@fault("mx-to-cname")
def f_mx_cname(d, rng):
    n = d.name("mxalias")
    d.lines += [f"@ MX 30 {n}", f"{n} CNAME mail"]
    return {"DZ003"}


@fault("target-no-address")
def f_noaddr(d, rng):
    d.lines.append(f"@ MX 40 {d.name('mailx')}")
    return {"DZ004"}


@fault("missing-glue")
def f_glue(d, rng):
    n = d.name("sub")
    d.lines += [f"{n} NS ns1.{n}", f"{n} NS ns2.example.net."]
    return {"DZ005"}


@fault("soa-missing", "soa")
def f_soa_missing(d, rng):
    i = next(k for k, ln in enumerate(d.lines) if " SOA " in ln)
    del d.lines[i]
    # The apex records after the SOA inherited its owner; give them an explicit "@".
    while i < len(d.lines) and d.lines[i][:1] in (" ", "	"):
        d.lines[i] = "@ " + d.lines[i].lstrip()
        i += 1
    return {"DZ006"}


@fault("serial-bad-date", "soa")
def f_serial(d, rng):
    for i, ln in enumerate(d.lines):
        if " SOA " in ln:
            d.lines[i] = re.sub(r"\b2026\d{6}\b", f"2026{rng.randint(13, 19)}{rng.randint(1, 28):02d}01", ln)
    return {"DZ007"}


@fault("soa-timers", "soa")
def f_timers(d, rng):
    for i, ln in enumerate(d.lines):
        if " SOA " in ln:
            d.lines[i] = re.sub(r"(\b2026\d{6}\b\D+?)(\d+)(\s+)(\d+)", lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}{int(m.group(2)) * 2}", ln, count=1)
    return {"DZ008"}


@fault("single-ns", "ns")
def f_single_ns(d, rng):
    idx = [i for i, ln in enumerate(d.lines) if "IN NS " in ln]
    del d.lines[idx[1]]
    return {"DZ009"}


@fault("ttl-mismatch")
def f_ttl_mix(d, rng):
    n = d.name("rr")
    d.lines += [f"{n} 300 A {ip4(rng)}", f"{n} 3600 A {ip4(rng)}"]
    return {"DZ010"}


@fault("ttl-outlier")
def f_ttl_low(d, rng):
    d.lines.append(f"{d.name('fast')} {rng.choice([0, 5, 10, 30, 2592000])} A {ip4(rng)}")
    return {"DZ011"}


@fault("duplicate")
def f_dup(d, rng):
    n, a = d.name("dup"), ip4(rng)
    d.lines += [f"{n} A {a}", f"{n} A {a}"]
    return {"DZ012"}


@fault("wildcard-cname")
def f_wild(d, rng):
    d.lines.append(f"*.{d.name('apps')} CNAME ingress.example.net.")
    return {"DZ013"}


@fault("out-of-zone")
def f_ooz(d, rng):
    other = "example.org." if not d.apex.endswith("example.org.") else "example.net."
    d.lines.append(f"stray.{other} A {ip4(rng)}")
    return {"DZ014"}


@fault("trailing-dot")
def f_dot(d, rng):
    n = d.name("web")
    kind = rng.randrange(4)
    if kind == 0:
        d.lines.append(f"{n} CNAME www.{d.bare}")
    elif kind == 1:
        d.lines.append(f"{n} CNAME edge.example.net")
    elif kind == 2:
        d.lines.append("@ MX 50 mx.example.org")
    else:  # hard case: a TLD the heuristic does not know
        d.lines.append(f"{n} CNAME edge.provider.test")
    return {"DZ015"} | ({"DZ004"} if kind == 2 else set())


@fault("single-ns-delegation")
def f_lame(d, rng):
    d.lines.append(f"{d.name('sub')} NS ns.example.net.")
    return {"DZ016"}


@fault("occluded")
def f_occl(d, rng):
    n = d.name("sub")
    d.lines += [f"{n} NS ns1.example.net.", f"{n} NS ns2.example.net.", f"www.{n} A {ip4(rng)}"]
    return {"DZ017"}


@fault("takeover-cname")
def f_take(d, rng):
    d.lines.append(f"{d.name('site')} CNAME {rng.choice(WORDS)}-site.{rng.choice(TAKEOVER)}.")
    return {"DZ018"}


@fault("cname-chain")
def f_chain(d, rng):
    a, b = d.name("c"), d.name("c")
    d.lines += [f"{a} CNAME {b}", f"{b} CNAME mail"]
    return {"DZ019"}


@fault("null-mx-mixed")
def f_nullmx(d, rng):
    d.lines.append("@ MX 0 .")
    return {"DZ020"}


@fault("spf-two", "spf")
def f_spf_two(d, rng):
    d.lines.append('@ TXT "v=spf1 a -all"')
    return {"SP001"}


@fault("spf-plus-all", "spf")
def f_spf_all(d, rng):
    _set_spf(d, f"v=spf1 mx {rng.choice(['+all', 'all', '?all'])}")
    return {"SP002"}


@fault("spf-ptr", "spf")
def f_spf_ptr(d, rng):
    _set_spf(d, "v=spf1 mx ptr -all")
    return {"SP003"}


@fault("spf-too-many", "spf")
def f_spf_many(d, rng):
    if rng.random() < 0.5:
        _set_spf(d, "v=spf1 mx " + " ".join(f"include:_s{i}.{d.bare}" for i in range(3)) + " -all")
        for i in range(3):
            d.lines.append(f'_s{i} TXT "v=spf1 a:mail.{d.bare} a:ns1.{d.bare} exists:x{i}.example.net -all"')
    else:
        recs = " ".join(f"include:s{i}.vendor.example" for i in range(11))
        chunks = [f"v=spf1 {recs} -all"[k:k + 200] for k in range(0, 400, 200)]
        d.lines = [ln for ln in d.lines if not _apex_spf(ln)]
        d.lines.append("@ TXT " + " ".join(f'"{c}"' for c in chunks if c))
    return {"SP004"}


@fault("spf-void", "spf")
def f_spf_void(d, rng):
    _set_spf(d, f"v=spf1 mx include:_missing.{d.bare} -all")
    return {"SP005"}


@fault("spf-rr-type")
def f_spf_rr(d, rng):
    d.lines.append('@ SPF "v=spf1 mx -all"')
    return {"SP006"}


@fault("spf-syntax", "spf")
def f_spf_syn(d, rng):
    _set_spf(d, rng.choice(["v=spf1 mx ip4:192.0.2.300 -all", "v=spf1 mx inclde:_spf.example.net -all", f"v=spf1 a:mail.{d.bare}/33 -all"]))
    return {"SP007"}


@fault("spf-no-all", "spf")
def f_spf_noall(d, rng):
    _set_spf(d, "v=spf1 mx ip4:192.0.2.0/24")
    return {"SP008"}


@fault("dmarc-missing", "dmarc")
def f_dm_missing(d, rng):
    d.drop("_dmarc")
    return {"DM001"}


@fault("dmarc-none-no-rua", "dmarc")
def f_dm_none(d, rng):
    d.drop("_dmarc")
    d.lines.append('_dmarc TXT "v=DMARC1; p=none"')
    return {"DM002"}


@fault("dmarc-invalid", "dmarc")
def f_dm_bad(d, rng):
    d.drop("_dmarc")
    rec = rng.choice(['_dmarc TXT "v=DMARC1; p=block"', '_dmarc TXT "v=DMARC1; p=reject; pct=200"',
                      '_dmarc TXT "v=DMARC1; p=reject; adkim=x"', '_dmarc TXT "p=reject; v=DMARC1"'])
    d.lines.append(rec)
    # A record not starting with v=DMARC1 is ignored by receivers, so the domain also has no policy.
    return {"DM003", "DM001"} if '"p=reject' in rec else {"DM003"}


@fault("dmarc-pct", "dmarc")
def f_dm_pct(d, rng):
    d.replace("rua=mailto:dmarc@", f"pct={rng.choice([10, 25, 50, 90])}; rua=mailto:dmarc@")
    return {"DM004"}


@fault("dmarc-external-rua", "dmarc")
def f_dm_ext(d, rng):
    d.replace(f"rua=mailto:dmarc@{d.bare}", "rua=mailto:reports@example-reports.example")
    return {"DM005"}


@fault("dkim-short", "dkim")
def f_dkim_short(d, rng):
    d.lines.append(f"old._domainkey TXT {dkim_txt(rng.choice([512, 768, 1024]), rng.randint(1, 999))}")
    return {"DK001"}


@fault("dkim-testing", "dkim")
def f_dkim_t(d, rng):
    d.lines.append(f"tst._domainkey TXT {dkim_txt(2048, rng.randint(1, 999), 't=y; ')}")
    return {"DK002"}


@fault("dkim-malformed", "dkim")
def f_dkim_bad(d, rng):
    d.lines.append(rng.choice(['bad._domainkey TXT "v=DKIM1; k=dsa; p=AAAA"', 'bad._domainkey TXT "v=DKIM1; k=rsa; p=%%%%"',
                               'bad._domainkey TXT "k=rsa; v=DKIM1; p=AAAA"']))
    return {"DK003"}


@fault("caa-bad")
def f_caa(d, rng):
    d.lines.append(rng.choice(['@ CAA 0 iodef "security@example.com"', '@ CAA 128 tbs "x"', '@ CAA 0 issue "ca example net"']))
    return {"CA001"}


@fault("mta-sts-missing")
def f_sts(d, rng):
    d.drop("_mta-sts")
    return {"MS001"}


@fault("tls-rpt-missing")
def f_rpt(d, rng):
    d.drop("_smtp._tls")
    return {"MS002"}


# Hard negatives: legal constructs that resemble faults. Expected: nothing.
NEGATIVES: list[Callable[[Draft, random.Random], None]] = [
    lambda d, rng: d.lines.append(f"{d.name('host')}.dev A {ip4(rng)}"),
    lambda d, rng: d.lines.append(f"{d.name('w')} 300 A {ip4(rng)}"),
    lambda d, rng: d.lines.append(f"{d.name('ext')} CNAME app-{rng.randint(1, 99)}.example.net."),
    lambda d, rng: d.lines.extend([f"{(n := d.name('kid'))} NS ns1.{n}", f"{n} NS ns2.{n}", f"ns1.{n} A {ip4(rng)}", f"ns2.{n} A {ip4(rng)}"]),
    lambda d, rng: d.lines.append(f'{d.name("nomail")} MX 0 .'),
    lambda d, rng: d.lines.append('@ CAA 0 issue "ca.example.net; account=12345"'),
    lambda d, rng: d.lines.append('ed2._domainkey TXT "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="'),
    lambda d, rng: d.lines.append(f'_dmarc.{d.name("sub")} TXT "v=DMARC1; p=reject; rua=mailto:dmarc@{d.bare}"'),
    lambda d, rng: d.lines.append(f"{d.name('svc')} HTTPS 1 . alpn=h2"),
]


def make_corpus(n: int = 300, seed: int = 2026) -> list[dict]:
    rng = random.Random(seed)
    out = []
    for i in range(n):
        d = base_zone(rng, i)
        roll = rng.random()
        if roll < 0.12:
            kind = "clean"
        elif roll < 0.22:
            kind = "hard-negative"
            for neg in rng.sample(NEGATIVES, rng.randint(1, 3)):
                neg(d, rng)
        else:
            kind = "faulty"
            groups: set[str] = set()
            want = rng.choice([1, 1, 2, 3])
            for name, group, fn in rng.sample(FAULTS, len(FAULTS)):
                if group in groups:
                    continue
                groups.add(group)
                d.labels |= fn(d, rng)
                d.faults.append(name)
                if len(d.faults) >= want:
                    break
            if "soa-missing" in d.faults:
                d.labels.discard("DM001")  # DM001 only fires when the zone has an apex SOA
        out.append({"origin": d.apex, "text": "\n".join(d.lines) + "\n", "labels": set(d.labels), "faults": d.faults, "kind": kind})
    return out


if __name__ == "__main__":
    import argparse
    from pathlib import Path

    ap = argparse.ArgumentParser(description="write the synthetic corpus to a folder")
    ap.add_argument("--n", type=int, default=300)
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--out", default="eval/corpus")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    for item in make_corpus(a.n, a.seed):
        (out / f"{item['origin']}zone").write_text(
            f"; labels: {','.join(sorted(item['labels'])) or 'none'} faults: {','.join(item['faults']) or item['kind']}\n" + item["text"],
            encoding="utf-8")
    print(f"wrote {a.n} zones to {out}")
