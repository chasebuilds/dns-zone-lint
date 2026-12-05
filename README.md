# dns-zone-lint

Offline linter for DNS zone files and the email-authentication records inside them (SPF, DMARC, DKIM, CAA, MTA-STS, TLS-RPT). The RFC 1035 master-file parser and the SPF, DMARC and DKIM parsers are written from scratch in the standard library. It reads the files you give it and never makes a DNS query or any other network call.

A companion to [tls-lint](https://github.com/chasebuilds/tls-lint).

![HTML report, overview](docs/report-overview.png)

```
pip install .                 # stdlib only
pip install ".[crosscheck]"   # optional: dnspython, used only by the cross-check test
```

## Usage

```
dns-zone-lint lint example.com.zone                       # origin from the file name or a leading $ORIGIN
dns-zone-lint lint zonefile --origin example.com          # or say it
dns-zone-lint lint example.com.zone example.net.zone      # several zones: SPF includes are followed between them
dns-zone-lint lint example.com.zone -f sarif -o out.sarif # text | json | sarif | html
dns-zone-lint spf "v=spf1 mx include:_spf.example.net ~all" --zone example.net.zone
dns-zone-lint dmarc "v=DMARC1; p=none; rua=mailto:dmarc@example.com"
dns-zone-lint rules                                       # every rule with its citation (-f markdown for this table)
```

Flags for `lint`: `-f text|json|sarif|html`, `-o FILE`, `--fail-on error|warning|info|never` (default `error`; exit 1 when a finding at or above it exists, 2 when a file is missing or nothing parsed), `--disable DZ011,MS001`, `--no-hints`.

Try the bundled examples (synthetic zones with deliberate mistakes; names from RFC 2606, addresses from RFC 5737 and RFC 3849):

```
cd examples
dns-zone-lint lint example.com.zone example.net.zone
dns-zone-lint lint example.com.zone example.net.zone -f html -o report.html
```

```
example.com.zone:14: DZ003 [error] MX target backup-mx.example.com. is a CNAME (alias)
    fix: Point MX/NS/SRV at the canonical host name (the CNAME's target), which must have A/AAAA records. (RFC 2181 10.3; RFC 2782)
example.com.zone:27: DZ015 [warning] CNAME target 'mail.example.com' has no trailing dot and became mail.example.com.example.com.
    fix: A name without a final dot is relative to $ORIGIN. Write 'mail.example.com.' (with the dot) or just 'mail'. (RFC 1035 5.1)
example.com.zone:41: DK001 [error] DKIM key old._domainkey.example.com. is about 512 bits; verifiers must reject keys under 1024
```

### Suppressions

```
cache   10 IN A 192.0.2.40   ; dnslint: disable=DZ011        (this record only)
; dnslint: disable-file=MS001,MS002                          (whole file)
```

### Report

`-f html` writes one self-contained file: a frosted-glass page with no external requests (fonts fall back to system faces). Views: overview with an email-auth summary card per zone, findings with severity filters, a zone tree (names label by label from the apex, record types and finding counts per name), the SPF lookup path, and the rule list. `docs/report.html` is the report for the two example zones.

![Zone tree](docs/report-tree.png)
![Email auth](docs/report-email.png)

SARIF 2.1.0 output loads into GitHub code scanning. `action.yml` wraps the CLI as a composite GitHub Action, and `.pre-commit-hooks.yaml` exposes it as a pre-commit hook for `*.zone` and `*.db` files.

## How it works

```mermaid
flowchart LR
  A[zone file] --> L[lexer<br/>parens, quotes, escapes, comments]
  L --> P[parser<br/>$ORIGIN $TTL $INCLUDE $GENERATE<br/>owner/TTL/class inheritance]
  P --> Z[Zone: records with file + line]
  Z --> K[shared knowledge<br/>TXT, A/AAAA, MX of all given zones]
  Z --> R[40 rules]
  K --> S[SPF / DMARC / DKIM parsers<br/>lookup counter]
  S --> R
  R --> O[text / JSON / SARIF / HTML]
```

- **Parser.** RFC 1035 section 5 master files: `$ORIGIN`, `$TTL` (seconds or BIND units like `1h30m`), `$INCLUDE` with an optional origin (resolved inside the zone file's directory and refused if it escapes it; loops and depth over 8 are errors; the origin reverts afterwards), and BIND's `$GENERATE` with `$`, `${offset,width,base}` and `\$` (capped at 4096 records). Parentheses across lines, `;` comments, quoted strings with `\X` and `\DDD` escapes, escaped dots in names, `@`, relative and absolute names, owner inheritance from leading whitespace, TTL and class in either order, and TTL fallback ($TTL, then the last explicit TTL, then the SOA minimum). Record types with rdata validation: SOA, NS, A, AAAA, CNAME, DNAME, MX, TXT, SPF, SRV, CAA, PTR, DS, DNSKEY (presence and base64 only), TLSA, SVCB and HTTPS (basic SvcParams), plus RFC 3597 `\# len hex` for any type. Other known types are kept without rdata checks. Every record carries its file and line; every problem becomes a line-numbered parse error and the parser moves on.
- **SPF.** Terms, qualifiers, `ip4`/`ip6` networks, dual CIDR, macros and modifiers are parsed. The 10-lookup count follows `include` and `redirect` only into zones given on the command line. An include outside them costs its own lookup and is listed as unknown cost; nothing is resolved. Void lookups are counted for in-zone targets with no matching records.
- **DMARC and DKIM.** Tag-value parsing with RFC 7489 and RFC 6376 value checks. The DKIM RSA key size comes from parsing the DER SubjectPublicKeyInfo in `p=` (falling back to an estimate from its length if it is not DER).

## Rules

Codes: DZ zone integrity, SP SPF, DM DMARC, DK DKIM, CA CAA, MS MTA-STS and TLS-RPT. Some rules raise or lower severity per finding (for example DK001 is an error under 1024 bits and a warning under 2048; SP002 is an error for `+all` and a warning for `?all`). `dns-zone-lint rules -f markdown` prints this table with the fix hint for each rule.

| Code | Rule | Default severity | Reference |
|---|---|---|---|
| DZ000 | Zone file syntax error | error | RFC 1035 5.1 |
| DZ001 | CNAME at the zone apex | error | RFC 1034 3.6.2; RFC 1912 2.4 |
| DZ002 | CNAME coexists with other data | error | RFC 1034 3.6.2; RFC 2181 10.1 |
| DZ003 | MX, NS or SRV target is a CNAME | error | RFC 2181 10.3; RFC 2782 |
| DZ004 | In-zone target has no address | error | RFC 1035 3.3.9; RFC 1912 2.3 |
| DZ005 | Missing glue for an in-zone name server | error | RFC 1034 4.2.1; RFC 9471 |
| DZ006 | SOA missing, misplaced or repeated | error | RFC 1035 5.2; RFC 1034 4.3.4 |
| DZ007 | SOA serial format | warning | RFC 1912 2.2; RFC 1982 |
| DZ008 | SOA timer values out of range | warning | RFC 1912 2.2; RFC 2308 5 |
| DZ009 | Too few name servers at the apex | warning | RFC 1034 4.1; RFC 2182 5 |
| DZ010 | TTLs differ within an RRset | warning | RFC 2181 5.2 |
| DZ011 | TTL outlier | info | RFC 1912 2.2; RFC 8767 4 |
| DZ012 | Duplicate record | warning | RFC 2181 5 |
| DZ013 | Wildcard surprise | info | RFC 4592 2.1.1, 4.4 |
| DZ014 | Out-of-zone data | warning | RFC 1034 4.2.1; RFC 1035 5.2 |
| DZ015 | Missing trailing dot | warning | RFC 1035 5.1 |
| DZ016 | Lame-delegation hint | warning | RFC 1034 4.2.2; RFC 2182 5; RFC 1912 2.3 |
| DZ017 | Occluded data below a delegation | warning | RFC 1034 4.2.1; RFC 2181 6 |
| DZ018 | CNAME to a takeover-prone service | warning | RFC 1034 3.6.2 (aliasing); see 'can-i-take-over-xyz' community notes |
| DZ019 | CNAME chain or loop | info | RFC 1034 3.6.2; RFC 1912 2.4 |
| DZ020 | Null MX mixed with other MX | error | RFC 7505 3 |
| SP001 | More than one SPF record | error | RFC 7208 3.2, 4.5 |
| SP002 | Permissive 'all' | error | RFC 7208 5.1, 8 |
| SP003 | SPF 'ptr' mechanism | warning | RFC 7208 5.5 |
| SP004 | SPF DNS-lookup limit exceeded | error | RFC 7208 4.6.4 |
| SP005 | SPF void lookup | warning | RFC 7208 4.6.4, 5.2 |
| SP006 | Deprecated SPF record type | warning | RFC 7208 3.1, 14.1 |
| SP007 | SPF syntax error | error | RFC 7208 4.6, 12 |
| SP008 | SPF has no 'all' or redirect | info | RFC 7208 4.7 |
| DM001 | No DMARC record at the apex | warning | RFC 7489 6.1, 6.6.3 |
| DM002 | DMARC p=none without reports | warning | RFC 7489 6.3, 7 |
| DM003 | Invalid DMARC record | error | RFC 7489 6.3, 6.4, 6.6.3 |
| DM004 | DMARC pct below 100 | info | RFC 7489 6.3 (pct) |
| DM005 | DMARC reports sent outside the domain | warning | RFC 7489 7.1 |
| DK001 | DKIM RSA key too short | error | RFC 8301 3.2; RFC 6376 3.3.3 |
| DK002 | DKIM testing flag left on | warning | RFC 6376 3.6.1 (t=) |
| DK003 | Malformed DKIM key record | error | RFC 6376 3.6.1 |
| CA001 | CAA syntax | error | RFC 8659 4; RFC 8657 |
| MS001 | MTA-STS record | info | RFC 8461 3.1 |
| MS002 | TLS-RPT record | info | RFC 8460 3 |

## Evaluation

`eval/gen_corpus.py` builds a labeled corpus of synthetic zones: randomized clean bases with 0 to 3 injected faults, plus "hard negative" zones holding legal constructs that resemble faults. `eval/run_eval.py --write` scores every rule and writes [eval/results.md](eval/results.md).

**Caveat:** the corpus is synthetic, and one author wrote both the rules and the corpus. These numbers show the rules do what they were written to do; they do not measure accuracy on real zones.

Corpus: 300 zones: 220 with 1 to 3 injected faults, 34 clean, 46 hard-negative only. Clean or hard-negative zones with any finding: 0.

| Rule | Title | TP | FP | FN | Precision | Recall |
|---|---|---:|---:|---:|---:|---:|
| DZ000 | Zone file syntax error | 13 | 0 | 0 | 1.00 | 1.00 |
| DZ001 | CNAME at the zone apex | 11 | 0 | 0 | 1.00 | 1.00 |
| DZ002 | CNAME coexists with other data | 20 | 0 | 0 | 1.00 | 1.00 |
| DZ003 | MX, NS or SRV target is a CNAME | 12 | 0 | 0 | 1.00 | 1.00 |
| DZ004 | In-zone target has no address | 12 | 0 | 0 | 1.00 | 1.00 |
| DZ005 | Missing glue for an in-zone name server | 13 | 0 | 0 | 1.00 | 1.00 |
| DZ006 | SOA missing, misplaced or repeated | 11 | 0 | 0 | 1.00 | 1.00 |
| DZ007 | SOA serial format | 9 | 0 | 0 | 1.00 | 1.00 |
| DZ008 | SOA timer values out of range | 6 | 0 | 0 | 1.00 | 1.00 |
| DZ009 | Too few name servers at the apex | 10 | 0 | 0 | 1.00 | 1.00 |
| DZ010 | TTLs differ within an RRset | 6 | 0 | 0 | 1.00 | 1.00 |
| DZ011 | TTL outlier | 13 | 0 | 0 | 1.00 | 1.00 |
| DZ012 | Duplicate record | 11 | 0 | 0 | 1.00 | 1.00 |
| DZ013 | Wildcard surprise | 13 | 0 | 0 | 1.00 | 1.00 |
| DZ014 | Out-of-zone data | 6 | 0 | 0 | 1.00 | 1.00 |
| DZ015 | Missing trailing dot | 6 | 0 | 2 | 1.00 | 0.75 |
| DZ016 | Lame-delegation hint | 13 | 0 | 0 | 1.00 | 1.00 |
| DZ017 | Occluded data below a delegation | 8 | 0 | 0 | 1.00 | 1.00 |
| DZ018 | CNAME to a takeover-prone service | 14 | 0 | 0 | 1.00 | 1.00 |
| DZ019 | CNAME chain or loop | 10 | 0 | 0 | 1.00 | 1.00 |
| DZ020 | Null MX mixed with other MX | 9 | 0 | 0 | 1.00 | 1.00 |
| SP001 | More than one SPF record | 10 | 0 | 0 | 1.00 | 1.00 |
| SP002 | Permissive 'all' | 12 | 0 | 0 | 1.00 | 1.00 |
| SP003 | SPF 'ptr' mechanism | 7 | 0 | 0 | 1.00 | 1.00 |
| SP004 | SPF DNS-lookup limit exceeded | 11 | 0 | 0 | 1.00 | 1.00 |
| SP005 | SPF void lookup | 5 | 0 | 0 | 1.00 | 1.00 |
| SP006 | Deprecated SPF record type | 7 | 0 | 0 | 1.00 | 1.00 |
| SP007 | SPF syntax error | 9 | 0 | 0 | 1.00 | 1.00 |
| SP008 | SPF has no 'all' or redirect | 6 | 0 | 0 | 1.00 | 1.00 |
| DM001 | No DMARC record at the apex | 12 | 0 | 0 | 1.00 | 1.00 |
| DM002 | DMARC p=none without reports | 5 | 0 | 0 | 1.00 | 1.00 |
| DM003 | Invalid DMARC record | 6 | 0 | 0 | 1.00 | 1.00 |
| DM004 | DMARC pct below 100 | 11 | 0 | 0 | 1.00 | 1.00 |
| DM005 | DMARC reports sent outside the domain | 8 | 0 | 0 | 1.00 | 1.00 |
| DK001 | DKIM RSA key too short | 9 | 0 | 0 | 1.00 | 1.00 |
| DK002 | DKIM testing flag left on | 11 | 0 | 0 | 1.00 | 1.00 |
| DK003 | Malformed DKIM key record | 10 | 0 | 0 | 1.00 | 1.00 |
| CA001 | CAA syntax | 7 | 0 | 0 | 1.00 | 1.00 |
| MS001 | MTA-STS record | 13 | 0 | 0 | 1.00 | 1.00 |
| MS002 | TLS-RPT record | 12 | 0 | 0 | 1.00 | 1.00 |
| **all** | micro-average | 397 | 0 | 2 | 1.00 | 0.99 |

The two misses are the deliberately hard trailing-dot case: a relative name ending in a TLD the heuristic does not treat as a TLD (here `.test`), which a human would read as a forgotten dot. The first run of the corpus produced 13 false positives; all were labeling mistakes in the generator (the linter was right), and the labels were fixed rather than the rules.

## Tests

```
python -m pytest        # 270+ tests
python -m ruff check .
python eval/run_eval.py --check
```

The suite covers every parser feature (including a zone shaped like the RFC 1035 section 5.3 example, with names swapped for RFC 2606 ones), a round-trip test (parse, serialize to canonical form, parse again: same records, and the canonical form is a fixed point), mutation fuzzing and random bytes (the parser never crashes and every error has a line number in range), a positive and a negative fixture for every rule, SPF lookup counting (nesting, loops, voids, macros, external includes), SARIF shape, a run with sockets monkeypatched to fail, and a cross-check of parsed records against dnspython on the corpus when dnspython is installed (skipped otherwise).

## Limits

- **No live resolution.** Lame delegations, dangling CNAMEs and takeovers can only be hinted at from the zone text. DZ016 and DZ018 say "verify", not "confirmed". DKIM selectors that are not in the zone cannot be found, and DMARC report authorization records in other domains are not checked unless that zone is passed in.
- **No DNSSEC validation.** DS and DNSKEY are parsed for shape; signatures, key tags and chains are not checked. RRSIG/NSEC records are accepted but not validated.
- **Partial BIND extensions.** `$GENERATE` supports the common forms (no `${...}` nibble modes, limited record types); `$INCLUDE` must stay inside the zone file's directory. Views, `$DATE`, and other server-specific directives are not supported.
- **Heuristics.** The trailing-dot check (DZ015) uses a list of TLDs that rarely appear as ordinary labels, so it misses names under TLDs like `.dev` or `.app` on purpose. TTL and SOA timer ranges are conventional advice, not protocol limits.
- SPF `mx` mechanisms count one lookup each; the separate limit of 10 MX names per `mx` lookup (RFC 7208 4.6.4) is not modeled.

## Related projects

- [tls-lint](https://github.com/chasebuilds/tls-lint): offline X.509 and TLS config linter.
- [eml-trace](https://github.com/chasebuilds/eml-trace): reads the Authentication-Results these records produce on real messages.
- [dmarc-lens](https://github.com/chasebuilds/dmarc-lens): reads DMARC aggregate reports to see who sends as your domain and when it is safe to move to reject.
- [pcap-lite](https://github.com/chasebuilds/pcap-lite): from-scratch PCAP/PCAPNG parser with DNS, beacon and scan triage

## License

MIT, see [LICENSE](LICENSE).
