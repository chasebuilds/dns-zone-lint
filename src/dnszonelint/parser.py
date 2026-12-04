"""RFC 1035 master file parser (section 5), plus the BIND $GENERATE extension.

The parser never raises on bad input. Every problem becomes a ParseError with
the line it was found on, and parsing continues with the next entry.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from .model import ParseError, Record, Zone
from .names import ROOT, canon, is_absolute, make_absolute, validate

CLASSES = {"IN", "CH", "HS", "CS"}
NAME_TARGET_TYPES = {"NS", "CNAME", "PTR", "DNAME"}
VALIDATED_TYPES = {
    "SOA", "NS", "A", "AAAA", "CNAME", "DNAME", "MX", "TXT", "SPF", "SRV", "CAA",
    "PTR", "DS", "DNSKEY", "TLSA", "SVCB", "HTTPS",
}
OTHER_TYPES = {
    "HINFO", "NAPTR", "SSHFP", "RRSIG", "NSEC", "NSEC3", "NSEC3PARAM", "CDS", "CDNSKEY",
    "LOC", "RP", "AFSDB", "CERT", "OPENPGPKEY", "SMIMEA", "URI", "ZONEMD", "KEY", "SIG",
    "NULL", "DHCID", "IPSECKEY", "CSYNC", "HIP", "WKS", "MINFO", "MB", "MG", "MR", "TA", "DLV",
}
KNOWN_TYPES = VALIDATED_TYPES | OTHER_TYPES
TYPE_RE = re.compile(r"^TYPE\d{1,5}$")
TTL_RE = re.compile(r"^(\d+[wdhms])+$", re.IGNORECASE)
TTL_UNITS = {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}
MAX_TTL = 2**31 - 1
SUPPRESS_RE = re.compile(r"dnslint:\s*disable(-file)?\s*=\s*([A-Za-z0-9_,\s]+)")
GENERATE_TYPES = {"PTR", "CNAME", "DNAME", "A", "AAAA", "NS", "TXT", "SRV", "MX"}
MAX_GENERATE = 4096
MAX_INCLUDE_DEPTH = 8


# ---------------------------------------------------------------- lexer


@dataclass
class Token:
    text: str
    quoted: bool
    line: int


@dataclass
class Entry:
    line: int
    leading_ws: bool
    tokens: list[Token] = field(default_factory=list)
    comments: list[str] = field(default_factory=list)


def lex(text: str, errors: list[ParseError], file: str = "") -> list[Entry]:
    """Split master-file text into logical entries (one per RR or directive)."""
    entries: list[Entry] = []
    n = len(text)
    i = 0
    line = 1
    depth = 0
    paren_line = 0
    at_start = True
    cur: Entry | None = None
    while i < n:
        c = text[i]
        if at_start and depth == 0:
            cur = Entry(line, c in " \t")
            entries.append(cur)
            at_start = False
        assert cur is not None
        if c == "\n":
            line += 1
            at_start = True
            i += 1
            continue
        if c in " \t\r\f\v":
            i += 1
            continue
        if c == ";":
            j = text.find("\n", i)
            j = n if j < 0 else j
            cur.comments.append(text[i + 1 : j])
            i = j
            continue
        if c == "(":
            if depth == 0:
                paren_line = line
            depth += 1
            i += 1
            continue
        if c == ")":
            if depth == 0:
                errors.append(ParseError(line, "unbalanced ')'", file))
            else:
                depth -= 1
            i += 1
            continue
        if c == '"':
            start = line
            j = i + 1
            buf: list[str] = []
            closed = False
            while j < n:
                ch = text[j]
                if ch == "\\" and j + 1 < n:
                    if text[j + 1] == "\n":
                        line += 1
                    buf.append(text[j : j + 2])
                    j += 2
                    continue
                if ch == '"':
                    closed = True
                    break
                if ch == "\n":
                    break
                buf.append(ch)
                j += 1
            if not closed:
                errors.append(ParseError(start, "unterminated quoted string", file))
                i = j
                continue
            if not cur.tokens:
                cur.line = start
            cur.tokens.append(Token("".join(buf), True, start))
            i = j + 1
            continue
        j = i
        buf = []
        while j < n and text[j] not in ' \t\r\n;()"\f\v':
            if text[j] == "\\" and j + 1 < n and text[j + 1] != "\n":
                buf.append(text[j : j + 2])
                j += 2
                continue
            buf.append(text[j])
            j += 1
        if not cur.tokens:
            cur.line = line
        cur.tokens.append(Token("".join(buf), False, line))
        i = j
    if depth > 0:
        errors.append(ParseError(paren_line, "unclosed '(' at end of file", file))
    return [e for e in entries if e.tokens or e.comments]


# ---------------------------------------------------------------- value helpers


class RDataError(ValueError):
    pass


def parse_ttl(s: str) -> int | None:
    """Parse a TTL: plain seconds or BIND units like 1h30m. None when not a TTL."""
    if s.isdigit():
        v = int(s)
    elif TTL_RE.match(s):
        v = sum(int(num) * TTL_UNITS[unit.lower()] for num, unit in re.findall(r"(\d+)([wdhmsWDHMS])", s))
    else:
        return None
    return v


def decode_string(raw: str) -> bytes:
    """Decode a character-string with \\X and \\DDD escapes into bytes."""
    out = bytearray()
    i = 0
    while i < len(raw):
        ch = raw[i]
        if ch == "\\" and i + 1 < len(raw):
            if raw[i + 1 : i + 4].isdigit() and len(raw[i + 1 : i + 4]) == 3:
                v = int(raw[i + 1 : i + 4])
                if v > 255:
                    raise RDataError(f"escape \\{raw[i + 1 : i + 4]} is above 255")
                out.append(v)
                i += 4
                continue
            out.extend(raw[i + 1].encode("utf-8"))
            i += 2
            continue
        out.extend(ch.encode("utf-8"))
        i += 1
    return bytes(out)


def encode_string(data: bytes) -> str:
    """Canonical quoted presentation of a character-string."""
    parts = ['"']
    for b in data:
        if b in (0x22, 0x5C):
            parts.append("\\" + chr(b))
        elif 0x20 <= b < 0x7F:
            parts.append(chr(b))
        else:
            parts.append(f"\\{b:03d}")
    parts.append('"')
    return "".join(parts)


def _int(tok: Token, lo: int, hi: int, what: str) -> int:
    if tok.quoted or not tok.text.isdigit():
        raise RDataError(f"{what} must be an integer, got {tok.text!r}")
    v = int(tok.text)
    if not lo <= v <= hi:
        raise RDataError(f"{what} {v} is outside {lo}..{hi}")
    return v


def _ttl_field(tok: Token, what: str) -> int:
    v = None if tok.quoted else parse_ttl(tok.text)
    if v is None:
        raise RDataError(f"{what} must be a time value, got {tok.text!r}")
    if v > 2**32 - 1:
        raise RDataError(f"{what} {v} is too large")
    return v


def _name(tok: Token, origin: str, fld: str, raw_names: dict) -> str:
    if tok.quoted:
        raise RDataError(f"{fld} must be a domain name, not a quoted string")
    absolute = make_absolute(tok.text, origin)
    err = validate(absolute)
    if err:
        raise RDataError(err)
    raw_names[fld] = tok.text
    return canon(absolute)


def _hex(tokens: list[Token], what: str) -> str:
    s = "".join(t.text for t in tokens)
    if not s or len(s) % 2 or not re.fullmatch(r"[0-9A-Fa-f]+", s):
        raise RDataError(f"{what} must be an even-length hex string")
    return s.upper()


def _b64(tokens: list[Token], what: str) -> tuple[str, bytes]:
    s = "".join(t.text for t in tokens)
    try:
        raw = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError) as e:
        raise RDataError(f"{what} is not valid base64") from e
    return s, raw


def _need(tokens: list[Token], count: int, rtype: str, exact: bool = True) -> None:
    if len(tokens) < count or (exact and len(tokens) > count):
        want = f"{count}" if exact else f"at least {count}"
        raise RDataError(f"{rtype} needs {want} rdata fields, got {len(tokens)}")


def parse_rdata(rtype: str, tokens: list[Token], origin: str) -> tuple[tuple[str, ...], dict, dict]:
    """Validate rdata and return (canonical fields, parsed data, raw name inputs)."""
    data: dict = {}
    raw: dict = {}
    if tokens and tokens[0].text == "\\#" and not tokens[0].quoted:
        if len(tokens) < 2 or not tokens[1].text.isdigit():
            raise RDataError("generic rdata needs '\\# <length> <hex>'")
        length = int(tokens[1].text)
        hexdata = _hex(tokens[2:], "generic rdata") if length else ""
        if len(hexdata) // 2 != length:
            raise RDataError(f"generic rdata length {length} does not match {len(hexdata) // 2} octets")
        data["generic"] = True
        return ("\\#", str(length), *([hexdata] if hexdata else [])), data, raw

    if rtype == "A":
        _need(tokens, 1, rtype)
        try:
            addr = ipaddress.IPv4Address(tokens[0].text)
        except ValueError as e:
            raise RDataError(f"bad IPv4 address {tokens[0].text!r}") from e
        data["address"] = str(addr)
        return (str(addr),), data, raw
    if rtype == "AAAA":
        _need(tokens, 1, rtype)
        try:
            addr6 = ipaddress.IPv6Address(tokens[0].text)
        except ValueError as e:
            raise RDataError(f"bad IPv6 address {tokens[0].text!r}") from e
        data["address"] = str(addr6)
        return (str(addr6),), data, raw
    if rtype in NAME_TARGET_TYPES:
        _need(tokens, 1, rtype)
        target = _name(tokens[0], origin, "target", raw)
        data["target"] = target
        return (target,), data, raw
    if rtype == "MX":
        _need(tokens, 2, rtype)
        pref = _int(tokens[0], 0, 65535, "MX preference")
        target = _name(tokens[1], origin, "target", raw)
        data.update(pref=pref, target=target)
        return (str(pref), target), data, raw
    if rtype in ("TXT", "SPF"):
        if not tokens:
            raise RDataError(f"{rtype} needs at least one character-string")
        strings = []
        for t in tokens:
            b = decode_string(t.text)
            if len(b) > 255:
                raise RDataError(f"{rtype} character-string is {len(b)} octets; the limit is 255 (split it into quoted chunks)")
            strings.append(b)
        data["strings"] = strings
        data["text"] = b"".join(strings).decode("utf-8", "replace")
        return tuple(encode_string(b) for b in strings), data, raw
    if rtype == "SOA":
        _need(tokens, 7, rtype)
        mname = _name(tokens[0], origin, "mname", raw)
        rname = _name(tokens[1], origin, "rname", raw)
        serial = _int(tokens[2], 0, 2**32 - 1, "SOA serial")
        refresh, retry, expire, minimum = (_ttl_field(t, w) for t, w in zip(tokens[3:], ("refresh", "retry", "expire", "minimum"), strict=True))
        data.update(mname=mname, rname=rname, serial=serial, refresh=refresh, retry=retry, expire=expire, minimum=minimum)
        return (mname, rname, str(serial), str(refresh), str(retry), str(expire), str(minimum)), data, raw
    if rtype == "SRV":
        _need(tokens, 4, rtype)
        prio, weight, port = (_int(t, 0, 65535, w) for t, w in zip(tokens[:3], ("SRV priority", "SRV weight", "SRV port"), strict=True))
        target = _name(tokens[3], origin, "target", raw)
        data.update(priority=prio, weight=weight, port=port, target=target)
        return (str(prio), str(weight), str(port), target), data, raw
    if rtype == "CAA":
        _need(tokens, 3, rtype)
        flags = _int(tokens[0], 0, 255, "CAA flags")
        tag = tokens[1].text
        if tokens[1].quoted or not re.fullmatch(r"[A-Za-z0-9]+", tag):
            raise RDataError(f"CAA tag must be letters and digits, got {tag!r}")
        value = decode_string(tokens[2].text)
        data.update(flags=flags, tag=tag, value=value.decode("utf-8", "replace"))
        return (str(flags), tag.lower(), encode_string(value)), data, raw
    if rtype == "DS":
        _need(tokens, 4, rtype, exact=False)
        keytag = _int(tokens[0], 0, 65535, "DS key tag")
        alg = _int(tokens[1], 0, 255, "DS algorithm")
        dtype = _int(tokens[2], 0, 255, "DS digest type")
        digest = _hex(tokens[3:], "DS digest")
        data.update(keytag=keytag, algorithm=alg, digest_type=dtype, digest=digest)
        return (str(keytag), str(alg), str(dtype), digest), data, raw
    if rtype == "DNSKEY":
        _need(tokens, 4, rtype, exact=False)
        flags = _int(tokens[0], 0, 65535, "DNSKEY flags")
        proto = _int(tokens[1], 0, 255, "DNSKEY protocol")
        alg = _int(tokens[2], 0, 255, "DNSKEY algorithm")
        key, _ = _b64(tokens[3:], "DNSKEY public key")
        data.update(flags=flags, protocol=proto, algorithm=alg)
        return (str(flags), str(proto), str(alg), key), data, raw
    if rtype == "TLSA":
        _need(tokens, 4, rtype, exact=False)
        usage = _int(tokens[0], 0, 255, "TLSA usage")
        selector = _int(tokens[1], 0, 255, "TLSA selector")
        mtype = _int(tokens[2], 0, 255, "TLSA matching type")
        assoc = _hex(tokens[3:], "TLSA data")
        expect = {1: 32, 2: 64}.get(mtype)
        if expect and len(assoc) // 2 != expect:
            raise RDataError(f"TLSA matching type {mtype} needs a {expect}-octet digest, got {len(assoc) // 2}")
        data.update(usage=usage, selector=selector, mtype=mtype)
        return (str(usage), str(selector), str(mtype), assoc), data, raw
    if rtype in ("SVCB", "HTTPS"):
        _need(tokens, 2, rtype, exact=False)
        prio = _int(tokens[0], 0, 65535, f"{rtype} priority")
        target = _name(tokens[1], origin, "target", raw)
        params = _svc_params(tokens[2:])
        if prio == 0 and params:
            raise RDataError(f"{rtype} alias form (priority 0) must not carry SvcParams")
        data.update(priority=prio, target=target, params=params)
        return (str(prio), target, *params), data, raw
    # Known but unvalidated types: keep the tokens as given.
    out = tuple(encode_string(decode_string(t.text)) if t.quoted else t.text for t in tokens)
    if rtype in ("RP", "AFSDB", "MINFO"):
        data["names"] = [t.text for t in tokens]
    return out, data, raw


SVC_KEYS = {"mandatory", "alpn", "no-default-alpn", "port", "ipv4hint", "ech", "ipv6hint", "dohpath", "ohttp"}


def _svc_params(tokens: list[Token]) -> list[str]:
    params: list[str] = []
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t.quoted:
            raise RDataError("SvcParam value without a key")
        text = t.text
        if text.endswith("=") and i + 1 < len(tokens) and tokens[i + 1].quoted:
            text += tokens[i + 1].text
            i += 1
        key, _, value = text.partition("=")
        key = key.lower()
        if key not in SVC_KEYS and not re.fullmatch(r"key\d{1,5}", key):
            raise RDataError(f"unknown SvcParam key {key!r}")
        if key == "port" and not (value.isdigit() and int(value) <= 65535):
            raise RDataError(f"SvcParam port must be 0..65535, got {value!r}")
        if key in ("ipv4hint", "ipv6hint"):
            for a in value.split(","):
                try:
                    (ipaddress.IPv4Address if key == "ipv4hint" else ipaddress.IPv6Address)(a)
                except ValueError as e:
                    raise RDataError(f"bad address {a!r} in {key}") from e
        params.append(f"{key}={value}" if value else key)
        i += 1
    return params


# ---------------------------------------------------------------- $GENERATE


def generate_subst(template: str, i: int) -> str:
    """Expand $, ${offset,width,base} and the \\$ / $$ escapes for iterator i."""
    out: list[str] = []
    k = 0
    while k < len(template):
        ch = template[k]
        if ch == "\\" and template[k + 1 : k + 2] == "$":
            out.append("$")
            k += 2
            continue
        if ch == "$":
            nxt = template[k + 1 : k + 2]
            if nxt == "$":
                out.append("$")
                k += 2
                continue
            if nxt == "{":
                close = template.find("}", k)
                if close < 0:
                    raise RDataError("unterminated ${...} in $GENERATE")
                parts = template[k + 2 : close].split(",")
                try:
                    offset = int(parts[0]) if parts[0] else 0
                    width = int(parts[1]) if len(parts) > 1 else 0
                except ValueError as e:
                    raise RDataError("bad ${offset,width,base} in $GENERATE") from e
                base = parts[2] if len(parts) > 2 else "d"
                if base not in ("d", "o", "x", "X") or len(parts) > 3 or width > 32:
                    raise RDataError(f"unsupported $GENERATE modifier {template[k:close + 1]!r}")
                val = i + offset
                if val < 0:
                    raise RDataError("$GENERATE offset produced a negative value")
                out.append(format(val, f"0{width}{base}"))
                k = close + 1
                continue
            out.append(str(i))
            k += 1
            continue
        out.append(ch)
        k += 1
    return "".join(out)


# ---------------------------------------------------------------- parser


class _State:
    def __init__(self, origin: str):
        self.origin = origin
        self.default_ttl: int | None = None
        self.last_ttl: int | None = None
        self.soa_minimum: int | None = None
        self.last_class = "IN"
        self.last_owner: str | None = None
        self.last_owner_raw = ""


class ZoneParser:
    def __init__(self, sandbox: Path | None):
        self.sandbox = sandbox.resolve() if sandbox else None
        self.records: list[Record] = []
        self.errors: list[ParseError] = []
        self.includes: list[str] = []
        self.file_disabled: dict[str, set[str]] = {}
        self._stack: list[Path] = []

    def err(self, line: int, msg: str, file: str) -> None:
        self.errors.append(ParseError(line, msg, file))

    def run(self, text: str, state: _State, file: str, depth: int = 0) -> None:
        for entry in lex(text, self.errors, file):
            disabled = set()
            for c in entry.comments:
                for m in SUPPRESS_RE.finditer(c):
                    codes = {x.strip().upper() for x in m.group(2).replace(" ", ",").split(",") if x.strip()}
                    if m.group(1):
                        self.file_disabled.setdefault(file, set()).update(codes)
                    else:
                        disabled |= codes
            if not entry.tokens:
                continue
            first = entry.tokens[0]
            try:
                if first.text.startswith("$") and not first.quoted and not entry.leading_ws:
                    self.directive(entry, state, file, depth, frozenset(disabled))
                else:
                    self.record(entry, entry.tokens, state, file, frozenset(disabled), entry.leading_ws)
            except RDataError as e:
                self.err(entry.line, str(e), file)

    # -- directives
    def directive(self, entry: Entry, state: _State, file: str, depth: int, disabled: frozenset) -> None:
        name = entry.tokens[0].text.upper()
        args = entry.tokens[1:]
        if name == "$ORIGIN":
            if len(args) != 1 or args[0].quoted:
                raise RDataError("$ORIGIN needs exactly one domain name")
            new = make_absolute(args[0].text, state.origin)
            err = validate(new)
            if err:
                raise RDataError(err)
            state.origin = canon(new)
        elif name == "$TTL":
            if len(args) != 1:
                raise RDataError("$TTL needs exactly one value")
            ttl = parse_ttl(args[0].text)
            if ttl is None or ttl > MAX_TTL:
                raise RDataError(f"bad $TTL value {args[0].text!r}")
            state.default_ttl = ttl
        elif name == "$INCLUDE":
            self.include(entry, args, state, file, depth)
        elif name == "$GENERATE":
            self.generate(entry, args, state, file, disabled)
        else:
            raise RDataError(f"unknown directive {entry.tokens[0].text}")

    def include(self, entry: Entry, args: list[Token], state: _State, file: str, depth: int) -> None:
        if not args or len(args) > 2:
            raise RDataError("$INCLUDE needs a file name and an optional origin")
        if self.sandbox is None:
            raise RDataError("$INCLUDE is only allowed when parsing a zone file from disk")
        if depth >= MAX_INCLUDE_DEPTH:
            raise RDataError(f"$INCLUDE nested deeper than {MAX_INCLUDE_DEPTH}")
        target = (self.sandbox / args[0].text).resolve()
        try:
            target.relative_to(self.sandbox)
        except ValueError as e:
            raise RDataError(f"$INCLUDE {args[0].text!r} escapes the zone directory; refused") from e
        if target in self._stack:
            raise RDataError(f"$INCLUDE loop on {args[0].text!r}")
        if not target.is_file():
            raise RDataError(f"$INCLUDE file {args[0].text!r} not found")
        try:
            text = target.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            raise RDataError(f"cannot read $INCLUDE file {args[0].text!r}: {e.strerror}") from e
        sub = _State(state.origin)
        sub.default_ttl, sub.last_ttl, sub.soa_minimum = state.default_ttl, state.last_ttl, state.soa_minimum
        sub.last_class, sub.last_owner, sub.last_owner_raw = state.last_class, state.last_owner, state.last_owner_raw
        if len(args) == 2:
            new = make_absolute(args[1].text, state.origin)
            err = validate(new)
            if err:
                raise RDataError(err)
            sub.origin = canon(new)
        rel = os.path.relpath(target, self.sandbox).replace(os.sep, "/")
        self.includes.append(rel)
        self._stack.append(target)
        try:
            self.run(text, sub, rel, depth + 1)
        finally:
            self._stack.pop()
        # RFC 1035 5.1: the origin reverts after the include; TTL defaults carry over.
        state.last_ttl, state.soa_minimum = sub.last_ttl, sub.soa_minimum
        state.last_owner, state.last_owner_raw, state.last_class = sub.last_owner, sub.last_owner_raw, sub.last_class

    def generate(self, entry: Entry, args: list[Token], state: _State, file: str, disabled: frozenset) -> None:
        if len(args) < 4:
            raise RDataError("$GENERATE needs: range lhs [ttl] [class] type rhs")
        m = re.fullmatch(r"(\d+)-(\d+)(?:/(\d+))?", args[0].text)
        if not m:
            raise RDataError(f"bad $GENERATE range {args[0].text!r}")
        start, stop = int(m.group(1)), int(m.group(2))
        step = int(m.group(3) or 1)
        if stop < start or step == 0:
            raise RDataError("$GENERATE range must have start <= stop and step > 0")
        count = (stop - start) // step + 1
        if count > MAX_GENERATE:
            raise RDataError(f"$GENERATE would make {count} records; the limit here is {MAX_GENERATE}")
        lhs = args[1].text
        rest = args[2:]
        rtype_idx = next((k for k, t in enumerate(rest) if t.text.upper() in KNOWN_TYPES and k <= 2), None)
        if rtype_idx is None:
            raise RDataError("$GENERATE is missing a record type")
        rtype = rest[rtype_idx].text.upper()
        if rtype not in GENERATE_TYPES:
            raise RDataError(f"$GENERATE does not support type {rtype}")
        prefix = rest[:rtype_idx]
        rhs = rest[rtype_idx + 1 :]
        if not rhs:
            raise RDataError("$GENERATE is missing the right-hand side")
        for i in range(start, stop + 1, step):
            toks = [Token(generate_subst(lhs, i), False, entry.line)]
            toks += [Token(t.text, t.quoted, entry.line) for t in prefix]
            toks.append(Token(rtype, False, entry.line))
            toks += [Token(generate_subst(t.text, i), t.quoted, entry.line) for t in rhs]
            sub = Entry(entry.line, False, toks)
            self.record(sub, toks, state, file, disabled, False, generated=True)

    # -- resource records
    def record(self, entry: Entry, tokens: list[Token], state: _State, file: str, disabled: frozenset,
               inherit: bool, generated: bool = False) -> None:
        idx = 0
        if inherit:
            if state.last_owner is None:
                raise RDataError("record has no owner name and there is no previous owner to inherit")
            owner, owner_raw = state.last_owner, state.last_owner_raw
        else:
            tok = tokens[0]
            if tok.quoted:
                raise RDataError("owner name cannot be a quoted string")
            absolute = make_absolute(tok.text, state.origin)
            err = validate(absolute)
            if err:
                raise RDataError(err)
            owner, owner_raw = canon(absolute), tok.text
            idx = 1
        ttl: int | None = None
        rclass: str | None = None
        limit = idx + 2
        while idx < len(tokens) and idx < limit:
            t = tokens[idx]
            if t.quoted:
                break
            if ttl is None and (v := parse_ttl(t.text)) is not None:
                if v > MAX_TTL:
                    raise RDataError(f"TTL {v} is above 2^31-1 (RFC 2181 8)")
                ttl = v
            elif rclass is None and t.text.upper() in CLASSES:
                rclass = t.text.upper()
            else:
                break
            idx += 1
        if idx >= len(tokens):
            raise RDataError("record is missing its type")
        rtype = tokens[idx].text.upper()
        if tokens[idx].quoted or not (rtype in KNOWN_TYPES or TYPE_RE.match(rtype)):
            raise RDataError(f"unknown or missing record type {tokens[idx].text!r}")
        rdata, data, raw_names = parse_rdata(rtype, tokens[idx + 1 :], state.origin)
        if generated:
            data["generated"] = True
        explicit = ttl is not None
        if ttl is None:
            if state.default_ttl is not None:
                ttl = state.default_ttl
            elif state.last_ttl is not None:
                ttl = state.last_ttl
            elif rtype == "SOA":
                ttl = data["minimum"]
            elif state.soa_minimum is not None:
                ttl = state.soa_minimum
            else:
                raise RDataError("no TTL on this record and no $TTL or earlier TTL to fall back on")
        else:
            state.last_ttl = ttl
        if rtype == "SOA":
            state.soa_minimum = data["minimum"]
        rclass = rclass or state.last_class
        state.last_class = rclass
        state.last_owner, state.last_owner_raw = owner, owner_raw
        self.records.append(Record(owner, ttl, rclass, rtype, rdata, entry.line, file, data, raw_names,
                                   owner_raw, explicit, disabled))


def origin_from_filename(path: str | Path) -> str | None:
    """Guess an origin from names like example.com.zone, db.example.com or example.com."""
    name = Path(path).name
    for suffix in (".zone", ".db", ".txt", ".hosts"):
        if name.lower().endswith(suffix):
            name = name[: -len(suffix)]
    if name.lower().startswith("db."):
        name = name[3:]
    if "." in name and re.fullmatch(r"[A-Za-z0-9._-]+", name):
        return canon(name.rstrip(".") + ".")
    return None


def _initial_origin(text: str, origin: str | None) -> str:
    if origin:
        return canon(origin if is_absolute(origin) else origin + ".")
    m = re.match(r"\A(?:\s*(?:;[^\n]*)?\n)*\$ORIGIN[ \t]+(\S+)", text, re.IGNORECASE)
    if m and is_absolute(m.group(1)):
        return canon(m.group(1))
    return ROOT


def parse_text(text: str, origin: str | None = None, file: str = "", sandbox: str | Path | None = None) -> Zone:
    """Parse master-file text. origin defaults to a leading $ORIGIN, else the root."""
    start = _initial_origin(text, origin)
    parser = ZoneParser(Path(sandbox) if sandbox else None)
    parser.run(text, _State(start), file)
    apex = start
    soas = [r for r in parser.records if r.rtype == "SOA"]
    if start == ROOT and soas:
        apex = soas[0].owner
    return Zone(apex, file, parser.records, parser.errors, parser.includes,
                {k: set(v) for k, v in parser.file_disabled.items()})


def parse_file(path: str | Path, origin: str | None = None) -> Zone:
    """Parse a zone file. $INCLUDE paths resolve inside the zone file's directory."""
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        return Zone(canon(origin or ROOT), str(path), errors=[ParseError(0, f"cannot read file: {e.strerror}", str(path))])
    if origin is None and not re.match(r"\A(?:\s*(?:;[^\n]*)?\n)*\$ORIGIN", text, re.IGNORECASE):
        origin = origin_from_filename(p)
    zone = parse_text(text, origin, p.name, sandbox=p.resolve().parent)
    zone.file = p.name
    return zone


def serialize(zone: Zone) -> str:
    """Canonical text form: absolute names, explicit TTL and class on every record."""
    lines = ["$ORIGIN ."]
    lines += [r.to_text() for r in zone.records]
    return "\n".join(lines) + "\n"
