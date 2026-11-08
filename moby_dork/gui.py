"""Terminal UI (TUI) for moby-dork, built with Textual.

Wraps the decoupled compiler backend (parser / dialects / hashing / ct_triage /
vault) without modifying it. Three views:

  * Dork Studio   - live query -> AST tree, token budget meter, 6-dialect matrix.
  * CT Triage     - async crt.sh ingestion + DNS pre-flight, exclusion injection.
  * Vault Records - browse SQLite history, preview payloads, export NDJSON.

Run:  python -m moby_dork.gui
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import Screen
from textual.widgets import (
    Button,
    Checkbox,
    DataTable,
    Footer,
    Header,
    Input,
    Label,
    ProgressBar,
    Static,
    TabbedContent,
    TabPane,
    Tree,
)
from textual.worker import Worker, WorkerState

from . import ct_triage, vault
from .ast import And, Not, Op, Or, Phrase, Term
from .dialects import BUDGET, DIALECTS, Truncation, Unsupported, emit, leaves
from .hashing import canonical, hash_id
from .parser import parse


# =========================================================================== #
# Guided tutorial (designed for ADHD / dyslexic readers)
# =========================================================================== #
# Design rules applied throughout:
#   * One idea per step; the user is never asked to hold earlier steps in head.
#   * Progress ("Step 3 of 8") is always on screen -> lowers anxiety.
#   * Short, left-aligned lines. Bold for emphasis, never italics (italics are
#     harder for many dyslexic readers).
#   * Blank lines between points -> visual breathing room, easy to track.
#   * Every step ends with one concrete "Try this" action -> keeps focus.
#   * Fully self-paced: Back / Next / Skip, plus arrow keys. No timers.
#   * Warm off-white on dark, not harsh pure white, to reduce glare.

TUTORIAL_STEPS = [
    {
        "heading": "Welcome to moby-dork",
        "body": [
            "You write [b]one[/b] search query.",
            "moby-dork turns it into [b]6[/b] search formats for you.",
            "This quick tour takes about a minute.",
        ],
        "try": "Press [b]Next[/b] (or the → arrow key) to begin.",
    },
    {
        "heading": "Moving around",
        "body": [
            "[b]→[/b] or [b]Next[/b]  = forward",
            "[b]←[/b] or [b]Back[/b]  = back",
            "[b]Esc[/b] or [b]Skip tour[/b] = leave any time",
        ],
        "try": "You can reopen this tour later with [b]F1[/b].",
    },
    {
        "heading": "1 · Dork Studio — type here",
        "body": [
            "The top box is your query.",
            "As you type, everything below updates [b]live[/b].",
            "Nothing is saved until you choose to save it.",
        ],
        "try": "Try: type a word, then watch the panels change.",
    },
    {
        "heading": "2 · The query shape (AST)",
        "body": [
            "The left tree shows the [b]shape[/b] of your query.",
            "[b]And[/b] = all of these.",
            "[b]Or[/b]  = any of these.",
            "[b]Not[/b] = leave this out (a word with [b]-[/b] in front).",
        ],
        "try": "Try: type   admin -backup   and read the tree.",
    },
    {
        "heading": "3 · The token meter",
        "body": [
            "Search engines ignore very long queries.",
            "The bar fills as you add words.",
            "Keep it under [b]32[/b]. Green space = room to spare.",
        ],
        "try": "Try: watch the bar as you add a few words.",
    },
    {
        "heading": "4 · The 6 output panels",
        "body": [
            "Each panel is one search format.",
            "[b]Green[/b] text = ready to copy.",
            "[b]Red[/b] text  = that engine can't do it, and it",
            "tells you plainly [b]why[/b] (nothing is hidden).",
        ],
        "try": "Try: use [b]Copy[/b] on a green panel, or [b]Save[/b] to keep it.",
    },
    {
        "heading": "5 · CT Triage tab — find subdomains",
        "body": [
            "Type a domain. moby-dork looks up its subdomains.",
            "It marks each one [b]noise[/b] or [b]prod[/b].",
            "[b]Inject[/b] adds the noisy ones to your query to skip them.",
        ],
        "try": "Try: open the [b]CT Triage[/b] tab and look around.",
    },
    {
        "heading": "6 · Vault tab — your saved work",
        "body": [
            "Everything you save lands here.",
            "[b]Filter[/b] to find one. Click a row to [b]preview[/b] it.",
            "[b]Export NDJSON[/b] writes them all to a file.",
        ],
        "try": "You're ready. Press [b]Finish[/b] to start using moby-dork.",
    },
]


class TutorialScreen(Screen[bool]):
    """A calm, one-step-at-a-time walkthrough. Returns True if finished.

    A full-screen (not modal) view: a single, undistracted focus point, which
    suits the ADHD/dyslexia-friendly goal — and sidesteps a ModalScreen render
    bug seen with app-level ``Screen`` styling on this Textual build.
    """

    CSS = """
    TutorialScreen { align: center middle; background: #121317; }

    #tut-panel {
        width: 72; max-width: 90%; height: auto;
        background: #1b1d22; color: #ece9e4;
        border: round #8ab4f8; padding: 1 3;
    }
    #tut-progress-row { height: 1; margin-bottom: 1; }
    #tut-step { width: auto; color: #9aa0a6; }
    #tut-bar { width: 1fr; margin-left: 2; }

    #tut-heading {
        text-style: bold; color: #8ab4f8;
        margin-bottom: 1; text-align: left;
    }
    #tut-body { height: auto; margin-bottom: 1; }
    #tut-try {
        height: auto; color: #fdd663;
        border-top: solid #3c4043; padding-top: 1; margin-bottom: 1;
    }
    #tut-buttons { height: 3; align-horizontal: right; }
    #tut-buttons Button { margin-left: 2; }
    #tut-skip { color: #9aa0a6; }
    """

    BINDINGS = [
        ("right", "step_next", "Next"),
        ("left", "step_back", "Back"),
        ("escape", "skip", "Skip"),
    ]

    def __init__(self) -> None:
        super().__init__()
        self.index = 0

    def compose(self) -> ComposeResult:
        step = TUTORIAL_STEPS[0]
        total = len(TUTORIAL_STEPS)
        with Vertical(id="tut-panel"):
            with Horizontal(id="tut-progress-row"):
                yield Label(f"Step 1 of {total}", id="tut-step")
                yield ProgressBar(total=total, show_eta=False,
                                  show_percentage=False, id="tut-bar")
            yield Static(step["heading"], id="tut-heading")
            yield Static("\n\n".join(step["body"]), id="tut-body")
            yield Static(step["try"], id="tut-try")
            with Horizontal(id="tut-buttons"):
                yield Button("Skip tour", id="tut-skip")
                yield Button("← Back", id="tut-back")
                yield Button("Next →", variant="primary", id="tut-next")

    def on_mount(self) -> None:
        self._show_step()  # sets Back-disabled / labels for step 0
        self.query_one("#tut-next", Button).focus()

    # NOTE: must NOT be named ``_render`` — that shadows Textual's internal
    # Widget._render used by the paint pipeline and blanks the screen.
    def _show_step(self) -> None:
        step = TUTORIAL_STEPS[self.index]
        total = len(TUTORIAL_STEPS)
        self.query_one("#tut-step", Label).update(f"Step {self.index + 1} of {total}")
        self.query_one("#tut-bar", ProgressBar).update(progress=self.index + 1)
        self.query_one("#tut-heading", Static).update(step["heading"])
        self.query_one("#tut-body", Static).update("\n\n".join(step["body"]))
        self.query_one("#tut-try", Static).update(step["try"])
        self.query_one("#tut-back", Button).disabled = self.index == 0
        nxt = self.query_one("#tut-next", Button)
        nxt.label = "Finish ✓" if self.index == total - 1 else "Next →"

    def action_step_next(self) -> None:
        if self.index >= len(TUTORIAL_STEPS) - 1:
            self.dismiss(True)
        else:
            self.index += 1
            self._show_step()

    def action_step_back(self) -> None:
        if self.index > 0:
            self.index -= 1
            self._show_step()

    def action_skip(self) -> None:
        self.dismiss(False)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if event.button.id == "tut-next":
            self.action_step_next()
        elif event.button.id == "tut-back":
            self.action_step_back()
        elif event.button.id == "tut-skip":
            self.action_skip()


class MobyDorkApp(App):
    """Interactive TUI for moby-dork."""

    TITLE = "moby-dork"
    SUB_TITLE = "recon query compiler · press F1 for the guided tour"

    CSS = """
    Screen { background: #121317; color: #e0e2ec; }

    .section-title {
        text-style: bold; color: #8ab4f8;
        margin-top: 1; margin-bottom: 0;
    }

    #query-input { margin-bottom: 1; border: tall #3c4043; }
    #query-input:focus { border: tall #8ab4f8; }

    #budget-container { height: 3; margin-bottom: 1; }
    #budget-label { width: 22; padding-top: 1; }
    #budget-bar { width: 1fr; }

    #studio-split { height: 1fr; }
    #ast-pane {
        width: 38%; border: round #3c4043;
        padding: 0 1; margin-right: 1;
    }
    #matrix-scroll { width: 62%; border: round #3c4043; padding: 0 1; }

    .dialect-card {
        border: heavy #202124; background: #1a1b20;
        margin-bottom: 1; padding: 1; height: auto;
    }
    .dialect-card.error { border: heavy #5c2020; }
    .dialect-header { height: 3; }
    .dialect-title { text-style: bold; color: #c58af9; width: 1fr; padding-top: 1; }
    .output-box {
        background: #111215; color: #81c995;
        padding: 1; margin-top: 1; border: solid #2c2d32; height: auto;
    }
    .output-box.error { color: #f28b82; }

    #triage-controls { height: 3; margin-top: 1; margin-bottom: 1; }
    #apex-input { width: 2fr; margin-right: 1; }
    #no-dns-check { width: 16; margin-right: 1; }
    #btn-fetch-ct { width: 18; }
    #triage-status { height: 1; color: #fdd663; padding-left: 1; }
    #triage-table { height: 1fr; border: round #3c4043; }
    #exclusions-bar { height: 3; margin-top: 1; }
    #exclusions-label { width: 1fr; padding-top: 1; color: #9aa0a6; }

    #vault-controls { height: 3; margin-top: 1; margin-bottom: 1; }
    #vault-filter { width: 1fr; margin-right: 1; }
    #vault-table { height: 1fr; border: round #3c4043; }
    #vault-detail {
        height: 12; border: round #3c4043; margin-top: 1;
        padding: 1; background: #18191d;
    }
    """

    BINDINGS = [
        ("f1", "tutorial", "Tutorial"),
        ("ctrl+s", "save_current_matrix", "Save matrix"),
        ("f5", "refresh_vault", "Refresh vault"),
        ("q", "quit", "Quit"),
    ]

    TUTORIAL_FLAG = "tutorial_seen"

    # ---- layout --------------------------------------------------------- #
    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with TabbedContent(initial="tab-studio"):
            with TabPane("Dork Studio", id="tab-studio"):
                yield Label("Query Input:", classes="section-title")
                yield Input(
                    placeholder='site:example.edu "threat model" -filetype:pdf',
                    id="query-input",
                    value='site:example.edu "threat model" -filetype:pdf',
                )
                with Horizontal(id="budget-container"):
                    yield Label("Tokens: 0 / 32", id="budget-label")
                    yield ProgressBar(total=BUDGET, show_eta=False, id="budget-bar")
                with Horizontal(id="studio-split"):
                    with Vertical(id="ast-pane"):
                        yield Label("Neutral AST", classes="section-title")
                        yield Tree("Query", id="ast-tree")
                    with VerticalScroll(id="matrix-scroll"):
                        yield Label("Compiled Dialect Matrix", classes="section-title")
                        for d in DIALECTS:
                            with Vertical(id=f"card-{d}", classes="dialect-card"):
                                with Horizontal(classes="dialect-header"):
                                    yield Label(d.upper(), classes="dialect-title")
                                    yield Button("Copy", id=f"btn-copy-{d}")
                                    yield Button("Save", id=f"btn-save-{d}")
                                yield Static("No output", id=f"out-{d}", classes="output-box")

            with TabPane("CT Subdomain Triage", id="tab-triage"):
                with Horizontal(id="triage-controls"):
                    yield Input(placeholder="apex domain (e.g. example.edu)", id="apex-input")
                    yield Checkbox("DNS pre-flight", id="no-dns-check", value=True)
                    yield Button("Run Triage", variant="primary", id="btn-fetch-ct")
                yield Label("Ready.", id="triage-status")
                yield DataTable(id="triage-table")
                with Horizontal(id="exclusions-bar"):
                    yield Static("No exclusions generated yet.", id="exclusions-label")
                    yield Button("Inject into Query", id="btn-inject-exclusions", disabled=True)

            with TabPane("Vault Records", id="tab-vault"):
                with Horizontal(id="vault-controls"):
                    yield Input(placeholder="filter by raw query or dialect…", id="vault-filter")
                    yield Button("Export NDJSON", id="btn-export-ndjson")
                yield DataTable(id="vault-table")
                yield Static("Select a record above to preview details.", id="vault-detail")

        yield Footer()

    # ---- lifecycle ------------------------------------------------------ #
    def on_mount(self) -> None:
        tri = self.query_one("#triage-table", DataTable)
        tri.add_columns("Host", "Resolves", "Category")
        tri.cursor_type = "row"

        vt = self.query_one("#vault-table", DataTable)
        vt.add_columns("Hash", "Dialect", "Emitted", "Created At")
        vt.cursor_type = "row"

        self.last_exclusions: list[str] = []
        self.cached_compilations: dict[str, dict] = {}
        self._con = vault.connect()

        self.recompile(self.query_one("#query-input", Input).value)
        self.refresh_vault()

        # First-run onboarding: show the guided tour once, automatically.
        if vault.get_state(self._con, self.TUTORIAL_FLAG) != "1":
            self.action_tutorial()

    def action_tutorial(self) -> None:
        vault.set_state(self._con, self.TUTORIAL_FLAG, "1")
        self.push_screen(TutorialScreen())

    # =====================================================================
    # Dork Studio
    # =====================================================================
    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "query-input":
            self.recompile(event.value)
        elif event.input.id == "vault-filter":
            self.refresh_vault()

    def recompile(self, raw: str) -> None:
        tree_widget = self.query_one("#ast-tree", Tree)
        tree_widget.clear()
        blabel = self.query_one("#budget-label", Label)
        bar = self.query_one("#budget-bar", ProgressBar)

        if not raw.strip():
            tree_widget.root.set_label("Query (empty)")
            blabel.update("Tokens: 0 / 32")
            bar.update(progress=0)
            self.cached_compilations.clear()
            for d in DIALECTS:
                self._render_dialect_result(d, "", [])
            return

        try:
            tree = parse(raw)
        except Exception as exc:  # LexError / ParseError
            tree_widget.root.set_label("Query (invalid)")
            tree_widget.root.add_leaf(f"[red]Parse error: {exc}[/red]")
            tree_widget.root.expand()
            blabel.update("Tokens: ERR")
            bar.update(progress=0)
            self.cached_compilations.clear()
            for d in DIALECTS:
                self._render_dialect_result(d, "", [f"PARSER ERROR: {exc}"])
            return

        tree_widget.root.set_label("Query")
        self._populate_ast(tree_widget.root, tree)
        tree_widget.root.expand()

        leaf_count = len(list(leaves(tree)))
        blabel.update(f"Tokens: {leaf_count} / {BUDGET}")
        bar.update(progress=min(leaf_count, BUDGET))

        hid = hash_id(tree)
        canon = canonical(tree)
        self.cached_compilations.clear()
        for d in DIALECTS:
            diagnostics: list[str] = []
            out = ""
            try:
                out = emit(tree, d)
            except Unsupported as exc:
                diagnostics.append(f"UNSUPPORTED: {exc}")
            except Truncation as exc:
                diagnostics.append(
                    f"TRUNCATION: {exc.requested} leaf tokens exceed budget {exc.budget}."
                )
            self.cached_compilations[d] = {
                "hash_id": hid, "raw": raw, "canonical": canon,
                "dialect": d, "emitted": out, "diagnostics": diagnostics,
            }
            self._render_dialect_result(d, out, diagnostics)

    def _populate_ast(self, branch, node) -> None:
        if isinstance(node, And):
            sub = branch.add(f"And ({len(node.children)})")
            sub.expand()
            for child in node.children:
                self._populate_ast(sub, child)
        elif isinstance(node, Or):
            sub = branch.add(f"[magenta]Or[/magenta] ({len(node.children)})")
            sub.expand()
            for child in node.children:
                self._populate_ast(sub, child)
        elif isinstance(node, Not):
            sub = branch.add("Not")
            sub.expand()
            self._populate_ast(sub, node.child)
        elif isinstance(node, Op):
            branch.add_leaf(f"Op: [bold]{node.name}[/bold] → [yellow]{node.value}[/yellow]")
        elif isinstance(node, Phrase):
            branch.add_leaf(f'Phrase: [green]"{node.value}"[/green]')
        elif isinstance(node, Term):
            branch.add_leaf(f"Term: {node.value}")

    def _render_dialect_result(self, dialect: str, emitted, diagnostics: list[str]) -> None:
        card = self.query_one(f"#card-{dialect}", Vertical)
        box = self.query_one(f"#out-{dialect}", Static)
        if diagnostics:
            card.add_class("error")
            box.add_class("error")
            box.update("\n".join(diagnostics))
        else:
            card.remove_class("error")
            box.remove_class("error")
            if isinstance(emitted, dict):
                box.update(json.dumps(emitted, indent=2))
            else:
                box.update(emitted if emitted else "[dim]<empty>[/dim]")

    # ---- buttons -------------------------------------------------------- #
    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid.startswith("btn-copy-"):
            self._copy_dialect(bid[len("btn-copy-"):])
        elif bid.startswith("btn-save-"):
            self._save_single(bid[len("btn-save-"):])
        elif bid == "btn-fetch-ct":
            self.trigger_ct_triage()
        elif bid == "btn-inject-exclusions":
            self.inject_exclusions()
        elif bid == "btn-export-ndjson":
            self.export_ndjson()

    def _copy_dialect(self, dialect: str) -> None:
        rec = self.cached_compilations.get(dialect)
        if not rec or not rec["emitted"]:
            self.notify(f"Nothing to copy for {dialect}.", severity="warning")
            return
        val = rec["emitted"]
        text = json.dumps(val, indent=2) if isinstance(val, dict) else str(val)
        self.copy_to_clipboard(text)
        self.notify(f"Copied {dialect} to clipboard.")

    def _save_single(self, dialect: str) -> None:
        rec = self.cached_compilations.get(dialect)
        if not rec:
            return
        vault.save(self._con, **{k: rec[k] for k in
                   ("hash_id", "raw", "canonical", "dialect", "emitted", "diagnostics")})
        self.notify(f"Saved {dialect} ({rec['hash_id']}).")
        self.refresh_vault()

    def action_save_current_matrix(self) -> None:
        if not self.cached_compilations:
            self.notify("Nothing to save.", severity="warning")
            return
        for rec in self.cached_compilations.values():
            vault.save(self._con, **{k: rec[k] for k in
                       ("hash_id", "raw", "canonical", "dialect", "emitted", "diagnostics")})
        self.notify(f"Saved all {len(self.cached_compilations)} dialects.")
        self.refresh_vault()

    # =====================================================================
    # CT Triage (async)
    # =====================================================================
    def trigger_ct_triage(self) -> None:
        apex = self.query_one("#apex-input", Input).value.strip()
        if not apex:
            self.notify("Provide an apex domain.", severity="warning")
            return
        do_dns = self.query_one("#no-dns-check", Checkbox).value
        self.query_one("#btn-fetch-ct", Button).disabled = True
        self.query_one("#triage-status", Label).update(
            f"Triaging {apex} via crt.sh (DNS pre-flight: {do_dns})…"
        )
        self.run_worker(self._async_triage(apex, do_dns), exclusive=True, name="ct-triage")

    async def _async_triage(self, apex: str, do_dns: bool):
        # Network + DNS are blocking; keep them off the event loop.
        records = await asyncio.to_thread(
            ct_triage.triage, apex, do_dns, ct_triage.MAX_EXCLUDE
        )
        exclusions = ct_triage.exclusion_list(records, cap=ct_triage.MAX_EXCLUDE)
        return records, exclusions

    def on_worker_state_changed(self, event: Worker.StateChanged) -> None:
        if event.worker.name != "ct-triage":
            return
        if event.state == WorkerState.SUCCESS:
            records, exclusions = event.worker.result
            self.last_exclusions = exclusions
            table = self.query_one("#triage-table", DataTable)
            table.clear()
            for r in records:
                res = "[green]yes[/green]" if r.resolves else "[red]no[/red]"
                cat = f"[yellow]{r.category}[/yellow]" if r.category == "noise" else r.category
                table.add_row(r.host, res, cat)
            self.query_one("#triage-status", Label).update(
                f"{len(records)} host(s); {len(exclusions)} exclusion(s) ready."
            )
            label = self.query_one("#exclusions-label", Static)
            if exclusions:
                label.update("Exclusions: " + "  ".join(f"-site:{h}" for h in exclusions))
            else:
                label.update("No exclusions generated (crt.sh empty or unreachable).")
            self.query_one("#btn-inject-exclusions", Button).disabled = not exclusions
            self.query_one("#btn-fetch-ct", Button).disabled = False
        elif event.state == WorkerState.ERROR:
            self.query_one("#triage-status", Label).update(f"Triage failed: {event.worker.error}")
            self.query_one("#btn-fetch-ct", Button).disabled = False

    def inject_exclusions(self) -> None:
        if not self.last_exclusions:
            return
        qinput = self.query_one("#query-input", Input)
        tokens = [f"-site:{h}" for h in self.last_exclusions]
        existing = qinput.value.strip()
        additions = [t for t in tokens if t not in existing]
        qinput.value = (existing + " " + " ".join(additions)).strip() if additions else existing
        self.query_one(TabbedContent).active = "tab-studio"
        qinput.focus()
        self.notify(f"Injected {len(additions)} exclusion token(s).")

    # =====================================================================
    # Vault
    # =====================================================================
    def action_refresh_vault(self) -> None:
        self.refresh_vault()

    def refresh_vault(self) -> None:
        table = self.query_one("#vault-table", DataTable)
        flt = self.query_one("#vault-filter", Input).value
        table.clear()
        for row in vault.recent(self._con, query_filter=flt):
            emitted = row["emitted"]
            preview = (emitted[:52] + "…") if len(emitted) > 53 else emitted
            table.add_row(row["hash_id"], row["dialect"], preview,
                          row["created_at"], key=str(row["id"]))

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id != "vault-table" or event.row_key.value is None:
            return
        row = vault.get(self._con, int(event.row_key.value))
        if not row:
            return
        try:
            diags = json.loads(row["diagnostics"])
        except (json.JSONDecodeError, TypeError):
            diags = []
        detail = (
            f"[b]hash[/b] {row['hash_id']}   [b]dialect[/b] {row['dialect']}   "
            f"[b]created[/b] {row['created_at']}\n"
            f"[b]raw[/b]       {row['raw']}\n"
            f"[b]canonical[/b] {row['canonical']}\n"
            f"[b]emitted[/b]   {row['emitted']}\n"
            f"[b]diagnostics[/b] "
            + ("[red]" + "; ".join(diags) + "[/red]" if diags else "[green]none[/green]")
        )
        self.query_one("#vault-detail", Static).update(detail)

    def export_ndjson(self) -> None:
        out = Path.cwd() / "moby_vault_export.ndjson"
        count = vault.export_ndjson(self._con, out)
        self.notify(f"Exported {count} record(s) → {out}")


def main() -> None:
    MobyDorkApp().run()


if __name__ == "__main__":
    main()
