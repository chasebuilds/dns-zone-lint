"""Lint rules. Each rule has a code, default severity, a spec citation and a fix hint."""

from __future__ import annotations

import datetime as dt
import re
from collections import defaultdict
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from . import emailauth as ea
from .model import Finding, Record, Zone
from .names import ROOT, canon, is_subdomain, split_labels

# ---------------------------------------------------------------- context


class Ctx:
    """Indexes over one zone plus what is known from the other zones linted with it."""

    def __init__(self, zone: Zone, kb: ea.Knowledge, spf_include_targets: set[str]):
        self.zone = zone
        self.apex = zone.origin
        self.kb = kb
        self.spf_include_targets = spf_include_targets
        self.records = zone.records
        self.by_name: dict[str, list[Record]] = defaultdict(list)
        for r in zone.records:
            self.by_name[r.owner].append(r)
        self.delegations: dict[str, list[Record]] = defaultdict(list)
        for r in zone.records:
            if r.rtype == "NS" and r.owner != self.apex and self.in_zone(r.owner):
                self.delegations[r.owner].append(r)
        self.soa = next((r for r in zone.records if r.rtype == "SOA" and r.owner == self.apex), None)
        self.findings: list[tuple[Finding, Record | None]] = []

    def in_zone(self, name: str) -> bool:
        return self.apex == ROOT or is_subdomain(name, self.apex)

    def types_at(self, name: str) -> set[str]:
        return {r.rtype for r in self.by_name.get(name, [])}

    def rrs(self, name: str, rtype: str) -> list[Record]:
        return [r for r in self.by_name.get(name, []) if r.rtype == rtype]

    def has_address(self, name: str) -> bool:
        return bool(self.types_at(name) & {"A", "AAAA"})

    def delegation_for(self, name: str) -> str | None:
        """Closest delegation point at or above name (never the apex)."""
        labels = split_labels(name)
        apex_len = len(split_labels(self.apex))
        for k in range(0, len(labels) - apex_len):
            cand = ".".join(labels[k:]) + "."
            if cand in self.delegations:
                return cand
        return None

    def anchor_line(self) -> int:
        return self.soa.line if self.soa else 1

    def txt_at(self, name: str) -> list[Record]:
        return self.rrs(name, "TXT")


@dataclass
class Rule:
    code: str
    title: str
    severity: str
    category: str
    citation: str
    hint: str
    check: Callable[[Ctx], Iterator[tuple]]


RULES: dict[str, Rule] = {}


def rule(code: str, title: str, severity: str, category: str, citation: str, hint: str):
    def deco(fn: Callable[[Ctx], Iterator[tuple]]):
        RULES[code] = Rule(code, title, severity, category, citation, hint, fn)
        return fn

    return deco


# A check yields (message, record_or_None, severity_override_or_None).

RULES["DZ000"] = Rule("DZ000", "Zone file syntax error", "error", "zone", "RFC 1035 5.1",
                      "Fix the line so it parses; the record on it was skipped.", lambda ctx: iter(()))


# ---------------------------------------------------------------- zone integrity

DNSSEC_META = {"RRSIG", "NSEC", "NSEC3", "KEY", "SIG"}


@rule("DZ001", "CNAME at the zone apex", "error", "zone", "RFC 1034 3.6.2; RFC 1912 2.4",
      "The apex must hold SOA and NS, so it cannot be a CNAME. Use A/AAAA (or a provider ALIAS/flattening feature) instead.")
def dz001(ctx: Ctx):
    for r in ctx.rrs(ctx.apex, "CNAME"):
        yield f"CNAME at the apex {r.owner} points to {r.target}", r, None


@rule("DZ002", "CNAME coexists with other data", "error", "zone", "RFC 1034 3.6.2; RFC 2181 10.1",
      "A name with a CNAME can hold nothing else. Move the other records to the CNAME target, or replace the CNAME with A/AAAA.")
def dz002(ctx: Ctx):
    for name, recs in ctx.by_name.items():
        cnames = [r for r in recs if r.rtype == "CNAME"]
        if not cnames:
            continue
        distinct = {r.rdata for r in cnames}
        if len(distinct) > 1:
            yield f"{name} has {len(distinct)} different CNAME records; only one is allowed", cnames[1], None
        others = sorted({r.rtype for r in recs} - {"CNAME"} - DNSSEC_META)
        if others:
            yield f"{name} has a CNAME and also {', '.join(others)}", cnames[0], None


@rule("DZ003", "MX, NS or SRV target is a CNAME", "error", "zone", "RFC 2181 10.3; RFC 2782",
      "Point MX/NS/SRV at the canonical host name (the CNAME's target), which must have A/AAAA records.")
def dz003(ctx: Ctx):
    for r in ctx.records:
        if r.rtype in ("MX", "NS", "SRV") and r.target and r.target != ROOT and ctx.rrs(r.target, "CNAME"):
            yield f"{r.rtype} target {r.target} is a CNAME (alias)", r, None


@rule("DZ004", "In-zone target has no address", "error", "zone", "RFC 1035 3.3.9; RFC 1912 2.3",
      "Add A and/or AAAA records for the target host, or fix the target name.")
def dz004(ctx: Ctx):
    for r in ctx.records:
        if r.rtype not in ("MX", "NS", "SRV") or not r.target or r.target == ROOT:
            continue
        t = r.target
        if not ctx.in_zone(t) or ctx.delegation_for(t) or ctx.rrs(t, "CNAME") or ctx.has_address(t):
            continue
        if r.owner != ctx.apex and not ctx.in_zone(r.owner):
            continue
        yield f"{r.rtype} target {t} is inside this zone but has no A or AAAA record", r, None


@rule("DZ005", "Missing glue for an in-zone name server", "error", "zone", "RFC 1034 4.2.1; RFC 9471",
      "A name server inside the delegated child needs A/AAAA glue in this zone, or resolvers cannot reach it.")
def dz005(ctx: Ctx):
    for child, nss in ctx.delegations.items():
        for r in nss:
            t = r.target
            if t and ctx.delegation_for(t) and not ctx.has_address(t):
                yield f"delegation {child} uses name server {t}, which sits under a delegation but has no glue A/AAAA", r, None


@rule("DZ006", "SOA missing, misplaced or repeated", "error", "zone", "RFC 1035 5.2; RFC 1034 4.3.4",
      "A zone has exactly one SOA, at its apex. Check $ORIGIN or --origin if the SOA is at the wrong name.")
def dz006(ctx: Ctx):
    soas = [r for r in ctx.records if r.rtype == "SOA"]
    if not soas:
        yield f"zone {ctx.apex} has no SOA record", None, None
        return
    for r in soas:
        if r.owner != ctx.apex:
            yield f"SOA is at {r.owner}, not at the zone apex {ctx.apex}", r, None
    if len(soas) > 1:
        yield f"zone has {len(soas)} SOA records; only one is allowed", soas[1], None


@rule("DZ007", "SOA serial format", "warning", "zone", "RFC 1912 2.2; RFC 1982",
      "Use a date serial YYYYMMDDnn (for example 2026120401) and increase it on every change.")
def dz007(ctx: Ctx):
    if not ctx.soa:
        return
    serial = ctx.soa.data["serial"]
    s = str(serial)
    if serial == 0:
        yield "SOA serial is 0", ctx.soa, None
        return
    if len(s) == 10 and s[:2] in ("19", "20", "21"):
        try:
            dt.date(int(s[:4]), int(s[4:6]), int(s[6:8]))
        except ValueError:
            yield f"SOA serial {serial} looks like YYYYMMDDnn but {s[:8]} is not a real date", ctx.soa, None
            return
        if not 1990 <= int(s[:4]) <= 2100:
            yield f"SOA serial {serial} has an implausible year", ctx.soa, None
        return
    if len(s) == 10 and 1_000_000_000 <= serial <= 2_200_000_000:
        return  # Unix-time serial, a common and valid scheme.
    yield f"SOA serial {serial} is not date-based (YYYYMMDDnn)", ctx.soa, "info"


@rule("DZ008", "SOA timer values out of range", "warning", "zone", "RFC 1912 2.2; RFC 2308 5",
      "Typical values: refresh 1h-24h, retry below refresh, expire 1-6 weeks, negative-cache minimum 1m-1d.")
def dz008(ctx: Ctx):
    if not ctx.soa:
        return
    d = ctx.soa.data
    refresh, retry, expire, minimum = d["refresh"], d["retry"], d["expire"], d["minimum"]
    if not 1200 <= refresh <= 86400:
        yield f"SOA refresh {refresh}s is outside 1200..86400", ctx.soa, None
    if retry >= refresh:
        yield f"SOA retry {retry}s is not below refresh {refresh}s", ctx.soa, None
    elif retry < 120:
        yield f"SOA retry {retry}s is very short", ctx.soa, None
    if not 604800 <= expire <= 3628800:
        yield f"SOA expire {expire}s is outside 1..6 weeks (604800..3628800)", ctx.soa, None
    if expire <= refresh + retry:
        yield f"SOA expire {expire}s is not above refresh + retry", ctx.soa, "error"
    if not 60 <= minimum <= 86400:
        yield f"SOA minimum (negative-cache TTL) {minimum}s is outside 60..86400", ctx.soa, None


@rule("DZ009", "Too few name servers at the apex", "warning", "zone", "RFC 1034 4.1; RFC 2182 5",
      "List at least two NS records at the apex, ideally on different networks.")
def dz009(ctx: Ctx):
    ns = ctx.rrs(ctx.apex, "NS")
    if not ns:
        yield f"zone {ctx.apex} has no NS records at the apex", ctx.soa, "error"
    elif len({r.rdata for r in ns}) < 2:
        yield f"zone {ctx.apex} has only one name server", ns[0], None


@rule("DZ010", "TTLs differ within an RRset", "warning", "zone", "RFC 2181 5.2",
      "Give every record in the same name/type set the same TTL.")
def dz010(ctx: Ctx):
    groups: dict[tuple, list[Record]] = defaultdict(list)
    for r in ctx.records:
        groups[r.rrset_key()].append(r)
    for (owner, _cls, rtype), recs in groups.items():
        ttls = sorted({r.ttl for r in recs})
        if len(ttls) > 1:
            odd = next(r for r in recs if r.ttl != recs[0].ttl)
            yield f"{owner} {rtype} RRset has mixed TTLs {ttls}", odd, None


@rule("DZ011", "TTL outlier", "info", "zone", "RFC 1912 2.2; RFC 8767 4",
      "TTLs under a minute cause query load; over a week make changes slow to propagate. Use 300-86400 unless you mean it.")
def dz011(ctx: Ctx):
    for r in ctx.records:
        if r.ttl < 60:
            yield f"{r.owner} {r.rtype} TTL {r.ttl}s is under 60s", r, None
        elif r.ttl > 604800:
            yield f"{r.owner} {r.rtype} TTL {r.ttl}s is over one week", r, None


@rule("DZ012", "Duplicate record", "warning", "zone", "RFC 2181 5",
      "Remove the repeated line; servers silently drop duplicates, so the copy only hides edits.")
def dz012(ctx: Ctx):
    seen: dict[tuple, Record] = {}
    for r in ctx.records:
        k = (r.owner, r.rclass, r.rtype, r.rdata)
        if k in seen:
            yield f"{r.owner} {r.rtype} {' '.join(r.rdata)} duplicates line {seen[k].line}", r, None
        else:
            seen[k] = r


@rule("DZ013", "Wildcard surprise", "info", "zone", "RFC 4592 2.1.1, 4.4",
      "Wildcards answer for every name that does not exist, including typos. Prefer explicit names; never use a wildcard CNAME to a third party.")
def dz013(ctx: Ctx):
    for name, recs in ctx.by_name.items():
        labels = split_labels(name)
        if "*" in labels[1:]:
            yield f"{name}: '*' is only a wildcard as the leftmost label; here it is a literal asterisk", recs[0], "warning"
        if labels and labels[0] == "*":
            types = sorted({r.rtype for r in recs})
            if "CNAME" in types:
                yield f"wildcard CNAME {name} -> {ctx.rrs(name, 'CNAME')[0].target} answers for every undefined name", recs[0], "warning"
            else:
                yield f"wildcard {name} ({', '.join(types)}) answers for every undefined name below {name[2:]}", recs[0], None


@rule("DZ014", "Out-of-zone data", "warning", "zone", "RFC 1034 4.2.1; RFC 1035 5.2",
      "Records must be at or below the zone apex. Check $ORIGIN, or a name typed with a trailing dot by mistake.")
def dz014(ctx: Ctx):
    if ctx.apex == ROOT:
        return
    for r in ctx.records:
        if not is_subdomain(r.owner, ctx.apex):
            yield f"{r.owner} is outside zone {ctx.apex}; servers ignore it", r, None


# TLDs that rarely appear as an ordinary subdomain label. Words like "dev", "app", "test"
# or "me" are left out on purpose: "*.dev" or "api.test" are normal relative names.
COMMON_TLDS = {
    "com", "net", "org", "edu", "gov", "mil", "int", "arpa", "io", "info", "biz",
    "uk", "de", "fr", "jp", "cn", "ru", "nl", "eu", "ca", "au", "br", "es", "ch", "se", "pl", "example",
}


def _doubled(raw: str, apex: str) -> bool:
    """Does a relative name look like a full name that lost its trailing dot?"""
    if not raw or raw == "@" or raw.endswith(".") or "." not in raw:
        return False
    labels = split_labels(canon(raw))
    apex_labels = split_labels(apex)
    if apex_labels and labels[-len(apex_labels):] == apex_labels:
        return True
    return labels[-1] in COMMON_TLDS and len(labels) >= 2


@rule("DZ015", "Missing trailing dot", "warning", "zone", "RFC 1035 5.1",
      "A name without a final dot is relative to $ORIGIN. Write 'mail.example.com.' (with the dot) or just 'mail'.")
def dz015(ctx: Ctx):
    for r in ctx.records:
        if _doubled(r.owner_raw, ctx.apex):
            yield f"owner '{r.owner_raw}' has no trailing dot and became {r.owner}", r, None
        for fld, raw in r.raw_names.items():
            if _doubled(raw, ctx.apex):
                value = r.data.get(fld, r.target)
                yield f"{r.rtype} {fld} '{raw}' has no trailing dot and became {value}", r, None


IPV4_LIKE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}\.?$")


@rule("DZ016", "Lame-delegation hint", "warning", "zone", "RFC 1034 4.2.2; RFC 2182 5; RFC 1912 2.3",
      "Delegate to at least two name servers given by host name (never an IP). Confirm with the child's operator that they serve the zone.")
def dz016(ctx: Ctx):
    for r in ctx.records:
        if r.rtype == "NS" and IPV4_LIKE.match(r.raw_names.get("target", "")):
            yield f"NS target '{r.raw_names['target']}' is an IP address; NS must name a host", r, None
    for child, nss in ctx.delegations.items():
        if len({r.rdata for r in nss}) < 2:
            yield f"delegation {child} has only one name server", nss[0], None


@rule("DZ017", "Occluded data below a delegation", "warning", "zone", "RFC 1034 4.2.1; RFC 2181 6",
      "Data below a zone cut belongs in the child zone. Keep only NS, DS and glue A/AAAA here.")
def dz017(ctx: Ctx):
    for r in ctx.records:
        child = ctx.delegation_for(r.owner)
        if not child:
            continue
        if r.owner == child and r.rtype in ("NS", "DS", "RRSIG", "NSEC", "NSEC3"):
            continue
        if r.rtype in ("A", "AAAA") and any(r.owner in {ns.target for ns in v} for v in ctx.delegations.values()):
            continue
        yield f"{r.owner} {r.rtype} is at or below the delegation {child} and is hidden from resolvers", r, None


TAKEOVER_SUFFIXES = [
    "azurewebsites.net", "cloudapp.net", "cloudapp.azure.com", "trafficmanager.net", "blob.core.windows.net",
    "azureedge.net", "azure-api.net", "herokuapp.com", "herokudns.com", "github.io", "s3.amazonaws.com",
    "elasticbeanstalk.com", "ghost.io", "myshopify.com", "pantheonsite.io", "netlify.app", "surge.sh",
    "bitbucket.io", "readthedocs.io",
]
S3_WEBSITE = re.compile(r"(^|\.)s3-website[.-][a-z0-9-]+\.amazonaws\.com\.$|(^|\.)s3[.-][a-z0-9-]+\.amazonaws\.com\.$")


def takeover_suffix(target: str) -> str | None:
    t = target.lower()
    for suf in TAKEOVER_SUFFIXES:
        if t.endswith("." + suf + "."):
            return suf
    if S3_WEBSITE.search(t):
        return "s3 website endpoint"
    return None


@rule("DZ018", "CNAME to a takeover-prone service", "warning", "zone", "RFC 1034 3.6.2 (aliasing); see 'can-i-take-over-xyz' community notes",
      "Verify you still own the resource at the target. If the app/bucket/site was deleted, remove the CNAME before someone else claims the name.")
def dz018(ctx: Ctx):
    for r in ctx.records:
        if r.rtype == "CNAME" and r.target and (suf := takeover_suffix(r.target)):
            yield f"{r.owner} -> {r.target} ({suf}): verify ownership; not a confirmed takeover", r, None


@rule("DZ019", "CNAME chain or loop", "info", "zone", "RFC 1034 3.6.2; RFC 1912 2.4",
      "Point the CNAME straight at the final name. Loops never resolve.")
def dz019(ctx: Ctx):
    for r in ctx.records:
        if r.rtype != "CNAME":
            continue
        seen = [r.owner]
        cur = r.target
        while cur and ctx.rrs(cur, "CNAME") and cur not in seen:
            seen.append(cur)
            cur = ctx.rrs(cur, "CNAME")[0].target
        if cur in seen:
            cycle = seen[seen.index(cur):]
            if r.owner == min(cycle):
                yield f"CNAME loop: {' -> '.join([*cycle, cur])}", r, "error"
        elif len(seen) > 1:
            yield f"CNAME chain of {len(seen)} hops: {' -> '.join([*seen, cur or '?'])}", r, None


@rule("DZ020", "Null MX mixed with other MX", "error", "zone", "RFC 7505 3",
      "A null MX ('0 .') means 'accepts no mail' and must be the only MX at that name, with preference 0.")
def dz020(ctx: Ctx):
    for name, recs in ctx.by_name.items():
        mx = [r for r in recs if r.rtype == "MX"]
        null = [r for r in mx if r.target == ROOT]
        if null and len(mx) > len(null):
            yield f"{name} has a null MX and also real MX records", null[0], None
        for r in null:
            if r.data["pref"] != 0:
                yield f"null MX at {name} should use preference 0", r, "warning"


# ---------------------------------------------------------------- SPF


def spf_records(ctx: Ctx) -> dict[str, list[Record]]:
    out: dict[str, list[Record]] = defaultdict(list)
    for r in ctx.records:
        if r.rtype == "TXT" and ea.is_spf(r.text):
            out[r.owner].append(r)
    return out


@rule("SP001", "More than one SPF record", "error", "spf", "RFC 7208 3.2, 4.5",
      "Merge them into one 'v=spf1 ...' TXT record; two records make every check a permerror.")
def sp001(ctx: Ctx):
    for name, recs in spf_records(ctx).items():
        if len(recs) > 1:
            yield f"{name} has {len(recs)} SPF TXT records", recs[1], None


@rule("SP002", "Permissive 'all'", "error", "spf", "RFC 7208 5.1, 8",
      "End with '-all' (fail) or '~all' (softfail). '+all' authorizes the whole Internet; '?all' asserts nothing.")
def sp002(ctx: Ctx):
    for recs in spf_records(ctx).values():
        a = ea.parse_spf(recs[0].text).all_term
        if a and a.qualifier == "+":
            yield f"SPF at {recs[0].owner} ends with '{a.raw}', which lets any host send as this domain", recs[0], None
        elif a and a.qualifier == "?":
            yield f"SPF at {recs[0].owner} ends with '?all' (neutral), which gives receivers nothing to act on", recs[0], "warning"


@rule("SP003", "SPF 'ptr' mechanism", "warning", "spf", "RFC 7208 5.5",
      "Replace ptr with ip4/ip6 or a/mx; ptr is slow, unreliable and 'SHOULD NOT' be used.")
def sp003(ctx: Ctx):
    for recs in spf_records(ctx).values():
        if any(t.name == "ptr" for t in ea.parse_spf(recs[0].text).mechanisms):
            yield f"SPF at {recs[0].owner} uses the ptr mechanism", recs[0], None


@rule("SP004", "SPF DNS-lookup limit exceeded", "error", "spf", "RFC 7208 4.6.4",
      "Keep include/a/mx/ptr/exists/redirect at 10 or fewer in total, counting nested includes. Flatten or drop includes.")
def sp004(ctx: Ctx):
    for name, recs in spf_records(ctx).items():
        rep = ea.count_lookups(name, ea.parse_spf(recs[0].text), ctx.kb)
        unk = f"; {len(rep.unknown)} external include(s) add an unknown number more" if rep.unknown else ""
        if rep.count > 10:
            yield f"SPF at {name} needs at least {rep.count} DNS lookups (limit 10){unk}", recs[0], None
        for e in rep.errors:
            yield f"SPF at {name}: {e}", recs[0], None


@rule("SP005", "SPF void lookup", "warning", "spf", "RFC 7208 4.6.4, 5.2",
      "Remove mechanisms that point at names with no records; an include of a name with no SPF is a permerror.")
def sp005(ctx: Ctx):
    for name, recs in spf_records(ctx).items():
        rep = ea.count_lookups(name, ea.parse_spf(recs[0].text), ctx.kb)
        if not rep.voids:
            continue
        hard = any("no SPF record" in s.note for s in rep.steps) or len(rep.voids) > 2
        yield (f"SPF at {name} has {len(rep.voids)} void lookup(s): {', '.join(rep.voids)}", recs[0], "error" if hard else None)


@rule("SP006", "Deprecated SPF record type", "warning", "spf", "RFC 7208 3.1, 14.1",
      "Delete the SPF-type record and keep the policy only in a TXT record.")
def sp006(ctx: Ctx):
    for r in ctx.records:
        if r.rtype == "SPF":
            yield f"{r.owner} uses the SPF RR type (99), which is obsolete", r, None


@rule("SP007", "SPF syntax error", "error", "spf", "RFC 7208 4.6, 12",
      "Fix the term; receivers return permerror for the whole record.")
def sp007(ctx: Ctx):
    for recs in spf_records(ctx).values():
        for r in recs:
            for e in ea.parse_spf(r.text).errors:
                yield f"SPF at {r.owner}: {e}", r, None


@rule("SP008", "SPF has no 'all' or redirect", "info", "spf", "RFC 7208 4.7",
      "Add '-all' or '~all' at the end so unlisted senders get a definite result.")
def sp008(ctx: Ctx):
    for name, recs in spf_records(ctx).items():
        if name.rstrip(".") in ctx.spf_include_targets:
            continue
        spf = ea.parse_spf(recs[0].text)
        if not spf.errors and not spf.all_term and not spf.modifier("redirect"):
            yield f"SPF at {name} ends without 'all', so unmatched senders get neutral", recs[0], None


# ---------------------------------------------------------------- DMARC


def dmarc_sets(ctx: Ctx) -> dict[str, list[Record]]:
    out: dict[str, list[Record]] = defaultdict(list)
    for r in ctx.records:
        if r.rtype == "TXT" and split_labels(r.owner)[:1] == ["_dmarc"]:
            out[r.owner].append(r)
    return out


@rule("DM001", "No DMARC record at the apex", "warning", "dmarc", "RFC 7489 6.1, 6.6.3",
      "Publish _dmarc TXT \"v=DMARC1; p=none; rua=mailto:dmarc@<your domain>\" and tighten p= once reports look clean.")
def dm001(ctx: Ctx):
    if not ctx.soa:
        return
    if not any(ea.is_dmarc(r.text) for r in ctx.txt_at("_dmarc." + ctx.apex)):
        yield f"no DMARC policy at _dmarc.{ctx.apex}", None, None


@rule("DM002", "DMARC p=none without reports", "warning", "dmarc", "RFC 7489 6.3, 7",
      "p=none only makes sense while you collect reports. Add rua=mailto:... or move to quarantine/reject.")
def dm002(ctx: Ctx):
    for recs in dmarc_sets(ctx).values():
        good = [r for r in recs if ea.is_dmarc(r.text)]
        if len(good) == 1:
            d = ea.parse_dmarc(good[0].text)
            if d.policy == "none" and not d.report_uris("rua"):
                yield f"{good[0].owner} has p=none and no rua=, so it neither enforces nor reports", good[0], None


@rule("DM003", "Invalid DMARC record", "error", "dmarc", "RFC 7489 6.3, 6.4, 6.6.3",
      "Start with v=DMARC1, include p=, use only defined tags and values, and publish exactly one record.")
def dm003(ctx: Ctx):
    for name, recs in dmarc_sets(ctx).items():
        good = [r for r in recs if ea.is_dmarc(r.text)]
        for r in recs:
            if not ea.is_dmarc(r.text) and re.search(r"(^|;)\s*p\s*=|DMARC", r.text, re.IGNORECASE):
                yield f"{name}: TXT looks like DMARC but does not start with v=DMARC1; receivers ignore it", r, None
        if len(good) > 1:
            yield f"{name} has {len(good)} DMARC records; receivers then apply none", good[1], None
        for r in good:
            d = ea.parse_dmarc(r.text)
            for e in d.errors:
                yield f"{name}: {e}", r, None
            for w in d.warnings:
                yield f"{name}: {w}", r, "warning"


@rule("DM004", "DMARC pct below 100", "info", "dmarc", "RFC 7489 6.3 (pct)",
      "pct<100 applies the policy to only part of failing mail. Fine while ramping up; plan to reach 100.")
def dm004(ctx: Ctx):
    for recs in dmarc_sets(ctx).values():
        for r in recs:
            if ea.is_dmarc(r.text):
                d = ea.parse_dmarc(r.text)
                if "pct" in d.tags and d.pct < 100:
                    note = " (with p=none, pct changes nothing)" if d.policy == "none" else ""
                    yield f"{r.owner} pct={d.pct}: policy applies to {d.pct}% of failing mail{note}", r, None


@rule("DM005", "DMARC reports sent outside the domain", "warning", "dmarc", "RFC 7489 7.1",
      "The receiving domain must publish <your-domain>._report._dmarc.<their-domain> TXT \"v=DMARC1\", or reports are dropped.")
def dm005(ctx: Ctx):
    for name, recs in dmarc_sets(ctx).items():
        policy_domain = name[len("_dmarc."):].rstrip(".")
        for r in recs:
            if not ea.is_dmarc(r.text):
                continue
            d = ea.parse_dmarc(r.text)
            for tag in ("rua", "ruf"):
                for uri in d.report_uris(tag):
                    dom = ea.mailto_domain(uri)
                    if not dom or dom == policy_domain or dom.endswith("." + policy_domain):
                        continue
                    if ctx.apex != ROOT and (dom == ctx.apex.rstrip(".") or dom.endswith("." + ctx.apex.rstrip("."))):
                        continue
                    auth = f"{policy_domain}._report._dmarc.{dom}"
                    if ctx.kb.knows(dom) and any(ea.is_dmarc(t) for t in ctx.kb.txt.get(auth, [])):
                        continue
                    yield f"{tag} sends to {dom}; it needs an authorization record {auth}. TXT \"v=DMARC1\" (not checked offline)", r, None


# ---------------------------------------------------------------- DKIM


def dkim_records(ctx: Ctx) -> Iterator[tuple[Record, ea.DkimRecord]]:
    for r in ctx.records:
        labels = split_labels(r.owner)
        if r.rtype == "TXT" and "_domainkey" in labels[1:] and ea.looks_like_dkim(r.text):
            yield r, ea.parse_dkim(r.text)


@rule("DK001", "DKIM RSA key too short", "error", "dkim", "RFC 8301 3.2; RFC 6376 3.3.3",
      "Generate a 2048-bit RSA key (or Ed25519 alongside it), publish it under a new selector, then retire the old one.")
def dk001(ctx: Ctx):
    for r, d in dkim_records(ctx):
        if d.key_type == "rsa" and d.key_bits:
            if d.key_bits < 1024:
                yield f"DKIM key {r.owner} is about {d.key_bits} bits; verifiers must reject keys under 1024", r, None
            elif d.key_bits < 2048:
                yield f"DKIM key {r.owner} is about {d.key_bits} bits; 2048 is the recommended minimum", r, "warning"


@rule("DK002", "DKIM testing flag left on", "warning", "dkim", "RFC 6376 3.6.1 (t=)",
      "Remove t=y once signing works; verifiers may treat signed mail as unsigned while it is set.")
def dk002(ctx: Ctx):
    for r, d in dkim_records(ctx):
        if d.testing:
            yield f"DKIM key {r.owner} has t=y (testing mode)", r, None


@rule("DK003", "Malformed DKIM key record", "error", "dkim", "RFC 6376 3.6.1",
      "Use 'v=DKIM1; k=rsa; p=<base64 SubjectPublicKeyInfo>' with v= first and each tag once.")
def dk003(ctx: Ctx):
    for r, d in dkim_records(ctx):
        for e in d.errors:
            yield f"DKIM key {r.owner}: {e}", r, None


# ---------------------------------------------------------------- CAA

CAA_TAGS = {"issue", "issuewild", "iodef", "contactemail", "contactphone", "issuemail", "issuevmc"}


@rule("CA001", "CAA syntax", "error", "caa", "RFC 8659 4; RFC 8657",
      "issue/issuewild take 'ca.example; key=value'; iodef takes a mailto: or https: URL. Flags are 0 or 128.")
def ca001(ctx: Ctx):
    for r in ctx.records:
        if r.rtype != "CAA" or r.data.get("generic"):
            continue
        flags, tag, value = r.data["flags"], r.data["tag"].lower(), r.data["value"]
        if flags not in (0, 128):
            yield f"CAA flags {flags} set reserved bits; use 0 or 128", r, "warning"
        if tag not in CAA_TAGS:
            if flags & 128:
                yield f"CAA tag '{tag}' is unknown and marked critical, so CAs must refuse to issue", r, None
            else:
                yield f"CAA tag '{tag}' is not a registered property; CAs ignore it", r, "info"
            continue
        if tag in ("issue", "issuewild"):
            m = re.fullmatch(r"\s*([A-Za-z0-9.-]*)\s*(;.*)?", value)
            if not m:
                yield f"CAA {tag} value {value!r} is not 'issuer-domain[; key=value]'", r, None
                continue
            dom = m.group(1)
            if dom and not re.fullmatch(r"([A-Za-z0-9-]+\.)+[A-Za-z0-9-]+", dom):
                yield f"CAA {tag} issuer {dom!r} is not a domain name", r, None
            for p in (m.group(2) or "").lstrip(";").split(";"):
                if p.strip() and not re.fullmatch(r"\s*[A-Za-z0-9]+=[\x21-\x3a\x3c-\x7e]*\s*", p):
                    yield f"CAA {tag} parameter {p.strip()!r} is not key=value", r, None
        elif tag == "iodef":
            if not re.fullmatch(r"(mailto:[^@\s]+@[^@\s]+|https?://\S+)", value):
                yield f"CAA iodef {value!r} must be a mailto: or http(s): URL", r, None


# ---------------------------------------------------------------- MTA-STS / TLS-RPT


def _has_real_mx(ctx: Ctx) -> bool:
    return any(r.target != ROOT for r in ctx.rrs(ctx.apex, "MX"))


@rule("MS001", "MTA-STS record", "info", "mta-sts", "RFC 8461 3.1",
      "Publish _mta-sts TXT \"v=STSv1; id=<changing id>\" plus the policy file at https://mta-sts.<domain>/.well-known/mta-sts.txt.")
def ms001(ctx: Ctx):
    name = "_mta-sts." + ctx.apex
    recs = [r for r in ctx.txt_at(name) if r.text.startswith("v=STS")]
    if not recs:
        if _has_real_mx(ctx):
            yield f"domain receives mail (has MX) but has no MTA-STS record at {name}", None, None
        return
    for e in ea.parse_mta_sts(recs[0].text):
        yield f"{name}: {e}", recs[0], "warning"


@rule("MS002", "TLS-RPT record", "info", "mta-sts", "RFC 8460 3",
      "Publish _smtp._tls TXT \"v=TLSRPTv1; rua=mailto:tlsrpt@<your domain>\" to get reports of TLS failures.")
def ms002(ctx: Ctx):
    name = "_smtp._tls." + ctx.apex
    recs = [r for r in ctx.txt_at(name) if r.text.startswith("v=TLSRPT")]
    if not recs:
        if _has_real_mx(ctx):
            yield f"domain receives mail (has MX) but has no TLS-RPT record at {name}", None, None
        return
    for e in ea.parse_tls_rpt(recs[0].text):
        yield f"{name}: {e}", recs[0], "warning"


def run_rules(ctx: Ctx, only: set[str] | None = None) -> list[tuple[Finding, Record | None]]:
    out: list[tuple[Finding, Record | None]] = []
    for code, rl in RULES.items():
        if only is not None and code not in only:
            continue
        for msg, rec, sev in rl.check(ctx):
            line = rec.line if rec else ctx.anchor_line()
            file = rec.file if rec else ctx.zone.file
            name = rec.owner if rec else ctx.apex
            out.append((Finding(code, sev or rl.severity, msg, file, line, name, ctx.apex), rec))
    return out
