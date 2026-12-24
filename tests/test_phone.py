"""Phone check tests. Numbers are public agencies or reserved fictional ranges."""
from __future__ import annotations

import json

import pytest

from moby_dork import cli, phone, vault
from moby_dork.console import MobyConsoleApp
from moby_dork.dialects import emit
from moby_dork.parser import parse

AGENCY = "(503) 986-1000"  # published government line in Salem, OR


def test_check_reads_us_number():
    r = phone.check(AGENCY)
    assert r.valid
    assert r.e164 == "+15039861000"
    assert r.region == "US"
    assert "OR" in r.area or "Oregon" in r.area
    assert r.timezones == ["America/Los_Angeles"]


@pytest.mark.parametrize("raw", ["503-986-1000", "5039861000", "+1 503 986 1000", "503.986.1000"])
def test_formats_agree(raw):
    assert phone.check(raw).e164 == "+15039861000"


def test_toll_free():
    assert phone.check("800-275-2273").line_type == "toll-free"


def test_region_applies_to_local_numbers():
    assert phone.check("020 7946 0018", "gb").e164 == "+442079460018"


def test_invalid_number_gets_no_queries():
    r = phone.check("123-456-7890")
    assert not r.valid
    assert r.queries == {}


@pytest.mark.parametrize("raw,region", [("hello", "US"), ("", "US"), (AGENCY, "ZZ")])
def test_unreadable_input_raises(raw, region):
    with pytest.raises(phone.PhoneError):
        phone.check(raw, region)


def test_queries_compile_for_google_and_bing():
    for q in phone.check(AGENCY).queries.values():
        for dialect in ("google", "bing"):
            assert "503-986-1000" in emit(parse(q), dialect)


def test_queries_never_target_people():
    text = " ".join(phone.check(AGENCY).queries.values()).lower()
    for site in ("facebook", "linkedin", "instagram", "whitepages", "spokeo", "truepeople"):
        assert site not in text


def test_cli_json_and_no_vault_write(capsys, monkeypatch):
    monkeypatch.setattr(vault, "connect", lambda *a: pytest.fail("phone must not open the vault"))
    assert cli.main(["phone", AGENCY, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["e164"] == "+15039861000"
    assert cli.main(["phone", AGENCY]) == 0
    assert "spam reports" in capsys.readouterr().out
    assert cli.main(["phone", "hello"]) == 1


async def test_console_phone_command(tmp_path, monkeypatch):
    monkeypatch.setattr(vault, "DB_PATH", tmp_path / "v.db")
    monkeypatch.setattr("moby_dork.console.HISTORY_PATH", tmp_path / "hist")
    app = MobyConsoleApp()
    async with app.run_test() as pilot:
        before = len(app.query("Block"))
        await app.dispatch_line(f"/phone {AGENCY}")
        await app.dispatch_line("/phone hello")
        await app.dispatch_line("/phone")
        await pilot.pause()
        assert len(app.query("Block")) == before + 3
