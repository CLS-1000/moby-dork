"""`moby-dork vault list` / `export` through the CLI entry point."""
from __future__ import annotations

import json

import pytest

from moby_dork import cli, vault


@pytest.fixture(autouse=True)
def temp_vault(tmp_path, monkeypatch):
    monkeypatch.setattr(vault, "DB_PATH", tmp_path / "v.db")


def test_list_empty_vault(capsys):
    assert cli.main(["vault", "list"]) == 0
    assert capsys.readouterr().out == ""


def test_list_shows_saved_queries(capsys):
    cli.main(["matrix", "site:example.com login"])
    capsys.readouterr()
    assert cli.main(["vault", "list"]) == 0
    out = capsys.readouterr().out
    assert "google" in out and "site:example.com login" in out
    assert "elasticsearch" in out


def test_list_json_decodes_columns(capsys):
    cli.main(["matrix", "site:example.com login"])
    capsys.readouterr()
    assert cli.main(["vault", "list", "--json"]) == 0
    rows = {r["dialect"]: r for r in json.loads(capsys.readouterr().out)}
    assert isinstance(rows["elasticsearch"]["emitted"], dict)
    assert rows["google"]["diagnostics"] == []


def test_export_through_cli(tmp_path):
    cli.main(["compile", "site:example.com login"])
    out = tmp_path / "out.ndjson"
    assert cli.main(["vault", "export", str(out)]) == 0
    assert len(out.read_text().splitlines()) == 1
