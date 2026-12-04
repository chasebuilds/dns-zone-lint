"""Small parsers for SPF (RFC 7208), DMARC (RFC 7489), DKIM key records (RFC 6376),
MTA-STS (RFC 8461) and TLS-RPT (RFC 8460) TXT records.

Nothing here touches the network. SPF lookup counting only follows includes and
redirects into zones the caller provides; everything else is marked unknown.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re
from dataclasses import dataclass, field

# ---------------------------------------------------------------- SPF

SPF_MECHS = {"all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"}
LOOKUP_MECHS = {"include", "a", "mx", "ptr", "exists"}
MACRO_RE = re.compile(r"%\{[slodiphcrtv]\d*r?[-.+,/_=]*\}|%%|%_|%-", re.IGNORECASE)
DOMAIN_SPEC_RE = re.compile(r"^(?:[A-Za-z0-9_-](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_-])?\.)*[A-Za-z0-9_-]{1,63}\.?$")


def is_spf(text: str) -> bool:
    t = text.lower()
    return t == "v=spf1" or t.startswith("v=spf1 ")


@dataclass
class SpfTerm:
    raw: str
    kind: str  # "mechanism" or "modifier"
    name: str
    qualifier: str = "+"
    domain: str | None = None
    value: str | None = None
    macro: bool = False


@dataclass
class SpfRecord:
    text: str
    terms: list[SpfTerm] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def mechanisms(self) -> list[SpfTerm]:
        return [t for t in self.terms if t.kind == "mechanism"]

    @property
    def all_term(self) -> SpfTerm | None:
        return next((t for t in self.terms if t.kind == "mechanism" and t.name == "all"), None)

    def modifier(self, name: str) -> SpfTerm | None:
        return next((t for t in self.terms if t.kind == "modifier" and t.name == name), None)


def _check_domain_spec(spec: str) -> tuple[bool, str | None]:
    """Return (has_macro, error)."""
    if not spec:
        return False, "empty domain-spec"
    if "%" in spec:
        leftover = MACRO_RE.sub("", spec)
        if "%" in leftover:
            return True, f"bad macro in {spec!r}"
        return True, None
    if not DOMAIN_SPEC_RE.match(spec):
        return False, f"invalid domain {spec!r}"
    if "." not in spec.rstrip("."):
        return False, f"{spec!r} is a single label; SPF names are never relative to the zone, write the full name"
    return False, None


def parse_spf(text: str) -> SpfRecord:
    rec = SpfRecord(text)
    parts = text.split()
    if not parts or parts[0].lower() != "v=spf1":
        rec.errors.append("record must start with 'v=spf1'")
        return rec
    seen_mods: set[str] = set()
    for raw in parts[1:]:
        m = re.match(r"^([A-Za-z][A-Za-z0-9_.-]*)=(.*)$", raw)
        if m:
            name, value = m.group(1).lower(), m.group(2)
            term = SpfTerm(raw, "modifier", name, value=value)
            if name in ("redirect", "exp"):
                if name in seen_mods:
                    rec.errors.append(f"'{name}=' appears more than once")
                seen_mods.add(name)
                term.macro, err = _check_domain_spec(value)
                term.domain = value.rstrip(".").lower() if not term.macro else value
                if err:
                    rec.errors.append(f"{name}: {err}")
            rec.terms.append(term)
            continue
        qualifier = "+"
        body = raw
        if body[:1] in "+-~?":
            qualifier, body = body[0], body[1:]
        name = re.match(r"^[A-Za-z0-9]*", body).group(0).lower()
        rest = body[len(name):]
        term = SpfTerm(raw, "mechanism", name, qualifier)
        rec.terms.append(term)
        if name not in SPF_MECHS:
            rec.errors.append(f"unknown mechanism {raw!r}")
            continue
        if name == "all":
            if rest:
                rec.errors.append(f"'all' takes no argument: {raw!r}")
        elif name in ("ip4", "ip6"):
            if not rest.startswith(":"):
                rec.errors.append(f"{name} needs an address: {raw!r}")
                continue
            try:
                net = ipaddress.ip_network(rest[1:], strict=False)
            except ValueError:
                rec.errors.append(f"bad {name} network {rest[1:]!r}")
                continue
            if (net.version == 4) != (name == "ip4"):
                rec.errors.append(f"{name} given a v{net.version} address: {raw!r}")
            term.value = str(net)
        elif name in ("include", "exists"):
            if not rest.startswith(":") or len(rest) < 2:
                rec.errors.append(f"{name} needs a domain: {raw!r}")
                continue
            term.macro, err = _check_domain_spec(rest[1:])
            term.domain = rest[1:] if term.macro else rest[1:].rstrip(".").lower()
            if err:
                rec.errors.append(f"{name}: {err}")
        else:  # a, mx, ptr
            m2 = re.fullmatch(r"(?::([^/]+))?(?:/(\d+))?(?://(\d+))?", rest)
            if not m2 or (name == "ptr" and (m2.group(2) or m2.group(3))):
                rec.errors.append(f"bad {name} mechanism {raw!r}")
                continue
            if m2.group(1):
                term.macro, err = _check_domain_spec(m2.group(1))
                term.domain = m2.group(1) if term.macro else m2.group(1).rstrip(".").lower()
                if err:
                    rec.errors.append(f"{name}: {err}")
            if m2.group(2) and int(m2.group(2)) > 32:
                rec.errors.append(f"IPv4 prefix /{m2.group(2)} is above 32 in {raw!r}")
            if m2.group(3) and int(m2.group(3)) > 128:
                rec.errors.append(f"IPv6 prefix //{m2.group(3)} is above 128 in {raw!r}")
    return rec


class Knowledge:
    """What the linter knows about DNS: only the zones it was given."""

    def __init__(self, apexes: list[str], txt: dict[str, list[str]], addresses: set[str], mx: set[str],
                 names: set[str] | None = None):
        self.apexes = [a.rstrip(".").lower() for a in apexes if a not in (".", "")]
        self.txt = {k.rstrip(".").lower(): v for k, v in txt.items()}
        self.spf = self.txt  # SPF texts are filtered with is_spf() where used
        self.addresses = {a.rstrip(".").lower() for a in addresses}
        self.mx = {a.rstrip(".").lower() for a in mx}
        self.names = {a.rstrip(".").lower() for a in (names or set())}

    def knows(self, domain: str) -> bool:
        d = domain.rstrip(".").lower()
        return any(d == a or d.endswith("." + a) for a in self.apexes)

    @classmethod
    def empty(cls) -> Knowledge:
        return cls([], {}, set(), set())


@dataclass
class LookupStep:
    term: str
    domain: str
    cost: int | None  # None = unknown (external or macro)
    note: str = ""
    depth: int = 0


@dataclass
class LookupReport:
    count: int = 0  # lookups we could count, including 1 per external include
    steps: list[LookupStep] = field(default_factory=list)
    unknown: list[str] = field(default_factory=list)  # external includes/redirects, nested cost not known
    voids: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def exact(self) -> bool:
        return not self.unknown


MAX_SPF_DEPTH = 10


def count_lookups(domain: str, record: SpfRecord, kb: Knowledge, _depth: int = 0,
                  _stack: tuple[str, ...] = (), report: LookupReport | None = None) -> LookupReport:
    """Count DNS-querying terms toward the RFC 7208 4.6.4 limit of 10.

    Includes and redirects are followed only into zones in `kb`. Anything else
    costs its own 1 lookup and is listed in `unknown`, because its nested cost
    cannot be known offline.
    """
    report = report or LookupReport()
    domain = domain.rstrip(".").lower()
    stack = (*_stack, domain)
    redirect = record.modifier("redirect")
    terms = [t for t in record.mechanisms if t.name in LOOKUP_MECHS]
    if redirect and not record.all_term:
        terms.append(redirect)
    for t in terms:
        report.count += 1
        target = t.domain or domain
        label = t.raw
        if t.macro:
            report.unknown.append(target)
            report.steps.append(LookupStep(label, target, None, "macro, cannot expand offline", _depth))
            continue
        if t.name in ("include", "redirect"):
            if not kb.knows(target):
                report.unknown.append(target)
                report.steps.append(LookupStep(label, target, None, "outside the given zones, nested cost unknown", _depth))
                continue
            if target in stack:
                report.errors.append(f"include loop: {' -> '.join((*stack, target))}")
                report.steps.append(LookupStep(label, target, 1, "loop", _depth))
                continue
            texts = [x for x in kb.spf.get(target, []) if is_spf(x)]
            if not texts:
                report.voids.append(target)
                report.steps.append(LookupStep(label, target, 1, "no SPF record at target (permerror)", _depth))
                continue
            if len(texts) > 1:
                report.errors.append(f"{target} has more than one SPF record (permerror)")
            report.steps.append(LookupStep(label, target, 1, "in-zone, followed", _depth))
            if _depth + 1 >= MAX_SPF_DEPTH:
                report.errors.append("include nesting too deep")
                continue
            count_lookups(target, parse_spf(texts[0]), kb, _depth + 1, stack, report)
            continue
        if t.name in ("a", "mx") and kb.knows(target):
            have = target in (kb.addresses if t.name == "a" else kb.mx)
            if not have:
                report.voids.append(target)
                report.steps.append(LookupStep(label, target, 1, f"no {'A/AAAA' if t.name == 'a' else 'MX'} at target (void lookup)", _depth))
                continue
        report.steps.append(LookupStep(label, target, 1, "", _depth))
    return report


# ---------------------------------------------------------------- tag=value records


def parse_tags(text: str) -> tuple[list[tuple[str, str]], list[str]]:
    tags: list[tuple[str, str]] = []
    errors: list[str] = []
    for part in text.split(";"):
        part = part.strip()
        if not part:
            continue
        if "=" not in part:
            errors.append(f"'{part}' is not tag=value")
            continue
        k, v = part.split("=", 1)
        k = k.strip()
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", k):
            errors.append(f"bad tag name {k!r}")
            continue
        tags.append((k, v.strip()))
    return tags, errors


# ---------------------------------------------------------------- DMARC

DMARC_TAGS = {"v", "p", "sp", "np", "rua", "ruf", "adkim", "aspf", "fo", "rf", "ri", "pct", "t", "psd"}
POLICIES = {"none", "quarantine", "reject"}


def is_dmarc(text: str) -> bool:
    return re.match(r"^\s*v\s*=\s*DMARC1\s*(;|$)", text) is not None


@dataclass
class DmarcRecord:
    text: str
    tags: dict[str, str] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def policy(self) -> str | None:
        return self.tags.get("p", "").lower() or None

    @property
    def pct(self) -> int:
        try:
            return int(self.tags.get("pct", "100"))
        except ValueError:
            return 100

    def report_uris(self, tag: str = "rua") -> list[str]:
        return [u.strip() for u in self.tags.get(tag, "").split(",") if u.strip()]


def mailto_domain(uri: str) -> str | None:
    m = re.match(r"^mailto:[^@!]+@([^!]+)(?:![0-9]+[kmgt]?)?$", uri.strip(), re.IGNORECASE)
    return m.group(1).rstrip(".").lower() if m else None


def _report_uri_ok(uri: str) -> bool:
    if uri.lower().startswith("mailto:"):
        return mailto_domain(uri) is not None
    return re.match(r"^https?://[^\s/]+", uri, re.IGNORECASE) is not None


def parse_dmarc(text: str) -> DmarcRecord:
    rec = DmarcRecord(text)
    tags, errs = parse_tags(text)
    rec.errors += errs
    if not tags or tags[0][0] != "v" or tags[0][1] != "DMARC1":
        rec.errors.append("first tag must be v=DMARC1")
    for k, v in tags:
        kl = k.lower()
        if kl in rec.tags:
            rec.errors.append(f"tag '{kl}' appears more than once")
        rec.tags[kl] = v
        if kl not in DMARC_TAGS:
            rec.warnings.append(f"unknown tag '{k}' (receivers ignore it)")
    p = rec.tags.get("p")
    if p is None:
        rec.errors.append("required tag 'p' is missing")
    for k in ("p", "sp", "np"):
        if k in rec.tags and rec.tags[k].lower() not in POLICIES:
            rec.errors.append(f"{k}={rec.tags[k]!r} is not none, quarantine or reject")
    for k in ("adkim", "aspf"):
        if k in rec.tags and rec.tags[k].lower() not in ("r", "s"):
            rec.errors.append(f"{k}={rec.tags[k]!r} must be r or s")
    if "pct" in rec.tags and not (rec.tags["pct"].isdigit() and 0 <= int(rec.tags["pct"]) <= 100):
        rec.errors.append(f"pct={rec.tags['pct']!r} must be an integer 0..100")
    if "ri" in rec.tags and not rec.tags["ri"].isdigit():
        rec.errors.append(f"ri={rec.tags['ri']!r} must be an integer number of seconds")
    if "fo" in rec.tags and not all(x.strip() in ("0", "1", "d", "s") for x in rec.tags["fo"].split(":")):
        rec.errors.append(f"fo={rec.tags['fo']!r} must be a colon list of 0, 1, d, s")
    if "rf" in rec.tags and rec.tags["rf"].lower() != "afrf":
        rec.errors.append(f"rf={rec.tags['rf']!r}: only afrf is defined")
    if "t" in rec.tags and rec.tags["t"].lower() not in ("y", "n"):
        rec.errors.append(f"t={rec.tags['t']!r} must be y or n")
    if "psd" in rec.tags and rec.tags["psd"].lower() not in ("y", "n", "u"):
        rec.errors.append(f"psd={rec.tags['psd']!r} must be y, n or u")
    for k in ("rua", "ruf"):
        for uri in rec.report_uris(k):
            if not _report_uri_ok(uri):
                rec.errors.append(f"{k} URI {uri!r} is not a valid mailto: or https: URI")
    return rec


# ---------------------------------------------------------------- DKIM

DKIM_TAGS = {"v", "h", "k", "n", "p", "s", "t"}


@dataclass
class DkimRecord:
    text: str
    tags: dict[str, str] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    key_type: str = "rsa"
    key_bits: int | None = None
    revoked: bool = False

    @property
    def testing(self) -> bool:
        return "y" in [x.strip().lower() for x in self.tags.get("t", "").split(":")]


def looks_like_dkim(text: str) -> bool:
    t = text.strip()
    return t.startswith("v=DKIM1") or re.search(r"(^|;)\s*p\s*=", t) is not None


def _der_len(data: bytes, i: int) -> tuple[int, int]:
    first = data[i]
    if first < 0x80:
        return first, i + 1
    n = first & 0x7F
    if n == 0 or n > 4 or i + 1 + n > len(data):
        raise ValueError("bad DER length")
    return int.from_bytes(data[i + 1 : i + 1 + n], "big"), i + 1 + n


def _der_tlv(data: bytes, i: int, tag: int) -> tuple[int, int]:
    """Return (content start, content end) for the TLV at i, which must have tag."""
    if i >= len(data) or data[i] != tag:
        raise ValueError("unexpected DER tag")
    length, start = _der_len(data, i + 1)
    if start + length > len(data):
        raise ValueError("DER length overruns")
    return start, start + length


def rsa_modulus_bits(der: bytes) -> int:
    """Bit length of the RSA modulus in a SubjectPublicKeyInfo or a bare RSAPublicKey."""
    s, e = _der_tlv(der, 0, 0x30)
    if s < len(der) and der[s] == 0x30:  # SubjectPublicKeyInfo: AlgorithmIdentifier first
        _, alg_end = _der_tlv(der, s, 0x30)
        bs, be = _der_tlv(der, alg_end, 0x03)
        inner = der[bs + 1 : be]  # skip unused-bits octet
        s, e = _der_tlv(inner, 0, 0x30)
        der = inner
    ns, ne = _der_tlv(der, s, 0x02)
    modulus = der[ns:ne].lstrip(b"\x00")
    return int.from_bytes(modulus, "big").bit_length()


def parse_dkim(text: str) -> DkimRecord:
    rec = DkimRecord(text)
    tags, errs = parse_tags(text)
    rec.errors += errs
    for idx, (k, v) in enumerate(tags):
        if k in rec.tags:
            rec.errors.append(f"tag '{k}' appears more than once")
        rec.tags[k] = v
        if k == "v" and idx != 0:
            rec.errors.append("v= must be the first tag when present")
    if "v" in rec.tags and rec.tags["v"] != "DKIM1":
        rec.errors.append(f"v={rec.tags['v']!r} must be DKIM1")
    rec.key_type = rec.tags.get("k", "rsa").lower()
    if rec.key_type not in ("rsa", "ed25519"):
        rec.errors.append(f"k={rec.tags.get('k')!r} is not rsa or ed25519")
    if "p" not in rec.tags:
        rec.errors.append("required tag 'p' (public key) is missing")
        return rec
    p = re.sub(r"\s+", "", rec.tags["p"])
    if not p:
        rec.revoked = True
        return rec
    try:
        key = base64.b64decode(p, validate=True)
    except (binascii.Error, ValueError):
        rec.errors.append("p= is not valid base64")
        return rec
    if rec.key_type == "ed25519":
        if len(key) != 32:
            rec.errors.append(f"ed25519 key is {len(key)} octets, expected 32")
        rec.key_bits = 256
        return rec
    if rec.key_type == "rsa":
        try:
            rec.key_bits = rsa_modulus_bits(key)
        except (ValueError, IndexError):
            # Not parseable DER: estimate from the size of the blob (SPKI adds ~38 octets).
            rec.key_bits = max(0, (len(key) - 38) * 8)
            rec.errors.append("p= is not a DER RSA public key; size estimated from length")
    return rec


# ---------------------------------------------------------------- MTA-STS / TLS-RPT


def parse_mta_sts(text: str) -> list[str]:
    tags, errors = parse_tags(text)
    d = dict(tags)
    if not tags or tags[0] != ("v", "STSv1"):
        errors.append("first tag must be v=STSv1")
    if not re.fullmatch(r"[A-Za-z0-9]{1,32}", d.get("id", "")):
        errors.append("id= must be 1-32 letters or digits")
    return errors


def parse_tls_rpt(text: str) -> list[str]:
    tags, errors = parse_tags(text)
    d = dict(tags)
    if not tags or tags[0] != ("v", "TLSRPTv1"):
        errors.append("first tag must be v=TLSRPTv1")
    uris = [u.strip() for u in d.get("rua", "").split(",") if u.strip()]
    if not uris:
        errors.append("rua= is required")
    for u in uris:
        if not (mailto_domain(u) or re.match(r"^https://\S+", u)):
            errors.append(f"rua URI {u!r} must be mailto: or https:")
    return errors

