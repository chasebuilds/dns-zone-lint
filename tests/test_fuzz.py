"""Mutation fuzzing: the parser and the rules never crash, and every error has a line number."""

from __future__ import annotations

import random

import pytest

from dnszonelint import lint_zones
from dnszonelint.parser import parse_text

from .conftest import CLEAN, EXAMPLES
from .test_parser import RFC1035_EXAMPLE
from .test_roundtrip import EXTRA

SEEDS = [CLEAN, RFC1035_EXAMPLE, EXTRA] + [p.read_text(encoding="utf-8") for p in sorted(EXAMPLES.glob("*.zone"))]
TRICKY = [*"()\";$@*. \t\n", "\\", "\\0", "\\999", "$GENERATE 1-3 ", "$INCLUDE x", "$ORIGIN ", "$TTL ", "IN", "SOA", "TXT",
          chr(0xE9), chr(0x2028), chr(0), chr(0xFFFD), "-", "65536", "9" * 12, "..", "\r\n", "((", "))"]


def mutate(text: str, rng: random.Random) -> str:
    for _ in range(rng.randint(1, 6)):
        op = rng.randrange(6)
        i = rng.randrange(len(text) + 1)
        if op == 0 and text:
            text = text[:i] + text[i + rng.randint(1, 8):]
        elif op == 1:
            text = text[:i] + rng.choice(TRICKY) + text[i:]
        elif op == 2:
            lines = text.split("\n")
            k = rng.randrange(len(lines))
            lines.insert(k, lines[rng.randrange(len(lines))])
            text = "\n".join(lines)
        elif op == 3:
            toks = text.split(" ")
            if len(toks) > 2:
                a, b = rng.randrange(len(toks)), rng.randrange(len(toks))
                toks[a], toks[b] = toks[b], toks[a]
            text = " ".join(toks)
        elif op == 4:
            text = text[:i]
        else:
            text = text[:i] + str(rng.randint(0, 2**40)) + text[i:]
    return text


@pytest.mark.parametrize("seed", range(6))
def test_mutations_never_crash(seed):
    rng = random.Random(seed)
    for n in range(60):
        base = SEEDS[(seed + n) % len(SEEDS)]
        text = mutate(base, rng)
        nlines = text.count("\n") + 1
        zone = parse_text(text, rng.choice(["example.com.", None]))
        for e in zone.errors:
            assert isinstance(e.line, int) and 1 <= e.line <= nlines, (e, text)
            assert e.message
        for r in zone.records:
            assert 1 <= r.line <= nlines
        res = lint_zones([zone])
        for f in res.findings:
            assert f.line >= 1


def test_random_bytes_never_crash():
    rng = random.Random(99)
    for _ in range(80):
        blob = bytes(rng.randrange(256) for _ in range(rng.randint(0, 400))).decode("latin-1")
        zone = parse_text(blob, "example.com.")
        assert all(e.line >= 1 for e in zone.errors)
        lint_zones([zone])
