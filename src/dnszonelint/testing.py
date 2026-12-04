"""Helpers for tests, fixtures and the synthetic eval corpus.

fake_rsa_spki() builds a DER SubjectPublicKeyInfo with a random odd modulus of
the requested size. It is shaped like an RSA key but is not one: no private key
exists, and it must never be used for anything but exercising the parser.
"""

from __future__ import annotations

import base64
import random

RSA_OID = bytes.fromhex("06092a864886f70d0101010500")  # rsaEncryption OID + NULL


def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _len(len(body)) + body


def _int(v: int) -> bytes:
    b = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return _tlv(0x02, b)


def fake_rsa_spki(bits: int, seed: int = 0) -> bytes:
    rng = random.Random(seed * 7919 + bits)
    n = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
    rsa_pub = _tlv(0x30, _int(n) + _int(65537))
    alg = _tlv(0x30, RSA_OID)
    return _tlv(0x30, alg + _tlv(0x03, b"\x00" + rsa_pub))


def fake_rsa_b64(bits: int, seed: int = 0) -> str:
    return base64.b64encode(fake_rsa_spki(bits, seed)).decode()


def dkim_txt(bits: int = 2048, seed: int = 0, extra: str = "") -> str:
    """A DKIM TXT rdata (quoted, split into 255-octet chunks)."""
    text = f"v=DKIM1; k=rsa; {extra}p={fake_rsa_b64(bits, seed)}"
    chunks = [text[i : i + 250] for i in range(0, len(text), 250)]
    return "( " + " ".join(f'"{c}"' for c in chunks) + " )"
