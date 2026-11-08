"""Headless UI tests for the moby-dork TUI (Textual ``run_test`` pilot).

These run without a real terminal, so they work in CI. The vault is pointed at a
temp DB via monkeypatch so tests never touch the user's real ``dork_vault.db``.
"""
from __future__ import annotations

import pytest

from moby_dork import gui, vault
from moby_dork.gui import MobyDorkApp, TUTORIAL_STEPS, TutorialScreen
from textual.widgets import Button, DataTable, Input, Label, Static



@pytest.fixture()
def temp_vault(tmp_path, monkeypatch):
    """Redirect the vault DB to a temp file for the duration of a test."""
    db = tmp_path / "test_vault.db"
    monkeypatch.setattr(vault, "DB_PATH", db)
    return db


async def test_studio_compiles_on_mount(temp_vault):
    app = MobyDorkApp()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        google = str(app.query_one("#out-google", Static).render())
        assert "site:example.edu" in google
        # github can't do site: -> diagnostic panel flagged as error
        assert "error" in app.query_one("#card-github").classes


async def test_budget_meter_updates(temp_vault):
    app = MobyDorkApp()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        app.query_one("#query-input", Input).value = "a b c d"
        await pilot.pause()
        assert "4 / 32" in str(app.query_one("#budget-label", Label).render())


async def test_invalid_query_flags_all_panels(temp_vault):
    app = MobyDorkApp()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        app.query_one("#query-input", Input).value = 'oops "unterminated'
        await pilot.pause()
        assert "error" in app.query_one("#card-google").classes


async def test_save_matrix_populates_vault(temp_vault):
    app = MobyDorkApp()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        app.action_save_current_matrix()
        await pilot.pause()
        assert app.query_one("#vault-table", DataTable).row_count == len(gui.DIALECTS)


# --------------------------------------------------------------------------- #
# Tutorial (ADHD/dyslexia-friendly onboarding)
# --------------------------------------------------------------------------- #
async def test_tutorial_autostarts_on_first_run(temp_vault):
    app = MobyDorkApp()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        assert isinstance(app.screen, TutorialScreen)
        # The "seen" flag is persisted so it won't nag on next launch.
        assert vault.get_state(app._con, app.TUTORIAL_FLAG) == "1"


async def test_tutorial_skipped_on_second_run(temp_vault):
    con = vault.connect(temp_vault)
    vault.set_state(con, MobyDorkApp.TUTORIAL_FLAG, "1")
    con.close()
    app = MobyDorkApp()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        assert not isinstance(app.screen, TutorialScreen)


async def test_tutorial_steps_forward_back_and_finishes(temp_vault):
    app = MobyDorkApp()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, TutorialScreen)
        assert screen.index == 0
        assert screen.query_one("#tut-back", Button).disabled is True

        screen.action_step_next()
        await pilot.pause()
        assert screen.index == 1
        assert screen.query_one("#tut-back", Button).disabled is False
        assert "Step 2 of" in str(screen.query_one("#tut-step", Label).render())

        screen.action_step_back()
        await pilot.pause()
        assert screen.index == 0

        # Jump to the last step; Next should read "Finish" and then dismiss.
        for _ in range(len(TUTORIAL_STEPS) - 1):
            screen.action_step_next()
        await pilot.pause()
        assert "Finish" in str(screen.query_one("#tut-next", Button).label)
        screen.action_step_next()
        await pilot.pause()
        assert not isinstance(app.screen, TutorialScreen)


async def test_tutorial_reopens_with_f1(temp_vault):
    con = vault.connect(temp_vault)
    vault.set_state(con, MobyDorkApp.TUTORIAL_FLAG, "1")  # suppress autostart
    con.close()
    app = MobyDorkApp()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        assert not isinstance(app.screen, TutorialScreen)
        await pilot.press("f1")
        await pilot.pause()
        assert isinstance(app.screen, TutorialScreen)


def test_tutorial_steps_are_well_formed():
    # Content contract: every step has a heading, body lines, and one action.
    for step in TUTORIAL_STEPS:
        assert step["heading"]
        assert isinstance(step["body"], list) and step["body"]
        assert step["try"]
