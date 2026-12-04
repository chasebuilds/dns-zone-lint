"""The linter must never touch the network."""

from __future__ import annotations

import socket

import pytest

from dnszonelint.cli import main

from .conftest import EXAMPLES


@pytest.fixture
def no_network(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket, "gethostbyname", refuse)


def test_full_run_without_network(no_network, tmp_path, capsys):
    files = [str(EXAMPLES / "example.com.zone"), str(EXAMPLES / "example.net.zone")]
    for fmt in ("text", "json", "sarif", "html"):
        main(["lint", *files, "-f", fmt, "-o", str(tmp_path / f"r.{fmt}")])
    main(["spf", "v=spf1 include:_spf.example.net include:spf.vendor.example -all"])
    main(["dmarc", "v=DMARC1; p=reject; rua=mailto:d@example.net"])
    capsys.readouterr()


def test_no_network_imports_in_package():
    import pathlib

    src = pathlib.Path(__file__).resolve().parent.parent / "src" / "dnszonelint"
    for p in src.glob("*.py"):
        text = p.read_text(encoding="utf-8")
        for banned in ("import socket", "urllib.request", "http.client", "import requests", "import dns"):
            assert banned not in text, (p.name, banned)
