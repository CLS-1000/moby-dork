"""Headless tests for the Toad-style console (Textual ``run_test`` pilot)."""
from __future__ import annotations

import pytest

from moby_dork import console, ct_triage, vault
from moby_dork.console import Block, MobyConsoleApp, Prompt, compile_all, status_line
from moby_dork.dialects import DIALECTS


@pytest.fixture()
def temp_vault(tmp_path, monkeypatch):
    db = tmp_path / "test_vault.db"
    monkeypatch.setattr(vault, "DB_PATH", db)
    monkeypatch.setattr(console, "HISTORY_PATH", tmp_path / "history")
    return db


def _blocks(app) -> list[Block]:
    return list(app.query(Block))


async def _submit(app, pilot, line: str) -> None:
    prompt = app.query_one("#prompt", Prompt)
    prompt.value = line
    prompt.focus()
    await pilot.press("enter")
    await pilot.pause()


# ---- pure helpers -------------------------------------------------------- #
def test_compile_all_flags_unsupported():
    c = compile_all('site:example.edu "threat model"')
    assert c.ok and c.tokens == 2
    assert "site:example.edu" in c.results["google"][0]
    assert c.results["github"][1]  # github can't do site:


def test_compile_all_parse_error():
    assert not compile_all('oops "unterminated').ok


def test_status_line_variants():
    assert "works on" in status_line("a b").plain
    assert "No command" in status_line("/nope").plain
    assert "Did you mean /save" in status_line("/sve").plain
    assert "shell" in status_line("!ls").plain


# ---- app ----------------------------------------------------------------- #
async def test_query_posts_matrix_block(temp_vault):
    app = MobyConsoleApp()
    async with app.run_test(size=(120, 40)) as pilot:
        before = len(_blocks(app))
        await _submit(app, pilot, "site:x.io admin")
        assert len(_blocks(app)) == before + 1
        assert app.last and app.last.raw == "site:x.io admin"


async def test_save_writes_all_dialects(temp_vault):
    app = MobyConsoleApp()
    async with app.run_test(size=(120, 40)) as pilot:
        await _submit(app, pilot, "admin -backup")  # autosave is on by default
        assert len(vault.recent(app._con)) == len(DIALECTS)


async def test_autosave_off(temp_vault):
    app = MobyConsoleApp()
    async with app.run_test(size=(120, 40)) as pilot:
        await _submit(app, pilot, "/autosave off")
        await _submit(app, pilot, "admin -backup")
        assert len(vault.recent(app._con)) == 0
        await _submit(app, pilot, "/save")
        assert len(vault.recent(app._con)) == len(DIALECTS)


async def test_unknown_command(temp_vault):
    app = MobyConsoleApp()
    async with app.run_test(size=(120, 40)) as pilot:
        await _submit(app, pilot, "/bogus")
        assert "No command" in str(_blocks(app)[-1].render())
        await _submit(app, pilot, "/triag")
        assert "Did you mean /triage" in str(_blocks(app)[-1].render())


async def test_history_up_arrow(temp_vault):
    app = MobyConsoleApp()
    async with app.run_test(size=(120, 40)) as pilot:
        await _submit(app, pilot, "first")
        await _submit(app, pilot, "second")
        await pilot.press("up")
        assert app.query_one("#prompt", Prompt).value == "second"
        await pilot.press("up")
        assert app.query_one("#prompt", Prompt).value == "first"


async def test_shell_passthrough(temp_vault):
    app = MobyConsoleApp()
    async with app.run_test(size=(120, 40)) as pilot:
        before = len(_blocks(app))
        await _submit(app, pilot, "!echo hello-moby")
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert len(_blocks(app)) == before + 1


async def test_triage_then_inject(temp_vault, monkeypatch):
    fake = [ct_triage.Host("dev.x.io", True, "noise"), ct_triage.Host("www.x.io", True, "prod")]
    monkeypatch.setattr(ct_triage, "triage", lambda apex, do_dns=True, cap=None: fake)
    app = MobyConsoleApp()
    async with app.run_test(size=(120, 40)) as pilot:
        await _submit(app, pilot, "site:x.io login")
        await _submit(app, pilot, "/triage x.io --no-dns")
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert app.last_exclusions
        await _submit(app, pilot, "/inject")
        assert "-site:dev.x.io" in app.last.raw


async def test_clear(temp_vault):
    app = MobyConsoleApp()
    async with app.run_test(size=(120, 40)) as pilot:
        await _submit(app, pilot, "a b")
        await _submit(app, pilot, "/clear")
        assert len(_blocks(app)) == 0


async def test_history_persists_between_sessions(temp_vault):
    app = MobyConsoleApp()
    async with app.run_test(size=(120, 40)) as pilot:
        await _submit(app, pilot, "site:x.io kept")
    app2 = MobyConsoleApp()
    async with app2.run_test(size=(120, 40)) as pilot:
        await pilot.press("up")
        assert app2.query_one("#prompt", Prompt).value == "site:x.io kept"


async def test_escape_stops_shell(temp_vault):
    app = MobyConsoleApp()
    async with app.run_test(size=(120, 40)) as pilot:
        await _submit(app, pilot, "!sleep 30")
        await pilot.pause(0.3)
        await pilot.press("escape")
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert "stopped" in app.last_shell["status"]


async def test_shell_streams_output(temp_vault):
    app = MobyConsoleApp()
    async with app.run_test(size=(120, 40)) as pilot:
        await _submit(app, pilot, "!printf 'one\\ntwo\\n'")
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert app.last_shell["lines"] == ["one", "two"]
        assert "done" in app.last_shell["status"]


async def test_escape_clears_prompt(temp_vault):
    app = MobyConsoleApp()
    async with app.run_test(size=(120, 40)) as pilot:
        app.query_one("#prompt", Prompt).value = "half typed"
        await pilot.press("escape")
        assert app.query_one("#prompt", Prompt).value == ""
