from __future__ import annotations

import json

import pytest

from dnszonelint.cli import main

from .conftest import CLEAN, EXAMPLES


def test_lint_examples_exit_1(capsys):
    rc = main(["lint", str(EXAMPLES / "example.com.zone"), str(EXAMPLES / "example.net.zone")])
    out = capsys.readouterr().out
    assert rc == 1
    assert "DZ015" in out and "SP001" in out and "1 suppressed" in out


def test_lint_clean_exit_0(tmp_path, capsys):
    p = tmp_path / "example.com.zone"
    p.write_text(CLEAN)
    assert main(["lint", str(p)]) == 0
    assert "0 error(s)" in capsys.readouterr().out


def test_lint_origin_flag_and_fail_on(tmp_path, capsys):
    p = tmp_path / "zonefile"
    p.write_text(CLEAN + "fast 5 A 192.0.2.9\n")
    assert main(["lint", str(p), "--origin", "example.com"]) == 0
    assert main(["lint", str(p), "--origin", "example.com", "--fail-on", "info"]) == 1
    assert main(["lint", str(p), "--origin", "example.com", "--fail-on", "info", "--disable", "DZ011"]) == 0
    capsys.readouterr()


@pytest.mark.parametrize("fmt", ["json", "sarif", "html"])
def test_lint_formats_to_file(tmp_path, fmt):
    out = tmp_path / f"report.{fmt}"
    main(["lint", str(EXAMPLES / "example.com.zone"), "-f", fmt, "-o", str(out)])
    text = out.read_text(encoding="utf-8")
    if fmt != "html":
        json.loads(text)
    else:
        assert "<!doctype html>" in text


def test_lint_missing_file(capsys):
    assert main(["lint", "no-such.zone"]) == 2


def test_spf_command(capsys):
    rc = main(["spf", "v=spf1 include:_spf.example.net ptr +all", "--domain", "example.com"])
    out = capsys.readouterr().out
    assert rc == 1 and "SP002" in out and "SP003" in out and "1+?" in out


def test_spf_command_follows_zone(capsys):
    rc = main(["spf", "v=spf1 include:_spf.example.net -all", "--zone", str(EXAMPLES / "example.net.zone"), "-f", "json"])
    doc = json.loads(capsys.readouterr().out)
    assert rc == 0 and doc["exact"] and doc["lookups"] == 2


def test_dmarc_command(capsys):
    rc = main(["dmarc", "v=DMARC1; p=none", "--domain", "example.org"])
    out = capsys.readouterr().out
    assert rc == 0 and "DM002" in out
    rc = main(["dmarc", "v=DMARC1; p=nah", "-f", "json"])
    doc = json.loads(capsys.readouterr().out)
    assert rc == 1 and doc["errors"]


@pytest.mark.parametrize("fmt", ["text", "json", "markdown"])
def test_rules_command(fmt, capsys):
    assert main(["rules", "-f", fmt]) == 0
    assert "DZ001" in capsys.readouterr().out


def test_module_entrypoint():
    import subprocess
    import sys

    r = subprocess.run([sys.executable, "-m", "dnszonelint", "rules"], capture_output=True, text=True,
                       env={**__import__("os").environ, "PYTHONPATH": str(EXAMPLES.parent / "src")})
    assert r.returncode == 0 and "SP004" in r.stdout
