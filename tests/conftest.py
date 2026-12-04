from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
FIXTURES = Path(__file__).resolve().parent / "fixtures"

# A zone that every rule passes. Rule fixtures append to it or edit it.
CLEAN = """$TTL 3600
@ IN SOA ns1 hostmaster ( 2026120401 7200 900 1209600 300 )
@ IN NS ns1
@ IN NS ns2
@ IN MX 10 mail
@ IN A 192.0.2.10
@ IN TXT "v=spf1 mx -all"
ns1 IN A 192.0.2.1
ns2 IN A 192.0.2.2
ns2 IN AAAA 2001:db8::2
mail IN A 192.0.2.25
www IN A 192.0.2.10
_dmarc IN TXT "v=DMARC1; p=reject; rua=mailto:dmarc@example.com"
_mta-sts IN TXT "v=STSv1; id=20261204"
_smtp._tls IN TXT "v=TLSRPTv1; rua=mailto:tlsrpt@example.com"
"""


@pytest.fixture
def clean() -> str:
    return CLEAN
