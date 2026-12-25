"""Toad-style console for moby-dork, built with Textual.

One scrolling stream of output blocks, one prompt docked at the bottom
(modelled on Will McGugan's Toad). It wraps the same decoupled backend as
``gui.py`` (parser / dialects / hashing / ct_triage / vault) without
modifying it.

What you type at the prompt:

    site:x.io (login OR admin)    compile a query -> all 6 dialects
    /triage example.edu           CT subdomain triage (crt.sh + DNS)
    /phone (503) 555-0100         check a phone number offline
    /inject                       add triage exclusions to the last query
    !dig example.edu              run a shell command, output in the stream
    /help                         everything else

Run:  moby-dork-console      (or: moby-dork console, python -m moby_dork.console)
"""
from __future__ import annotations

import asyncio
import difflib
import json
import os
import shlex
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from rich.console import Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.tree import Tree as RichTree
from textual import events
from textual.app import App, ComposeResult, SystemCommand
from textual.containers import VerticalScroll
from textual.screen import Screen
from textual.suggester import SuggestFromList
from textual.widgets import Footer, Header, Input, Static

from . import ct_triage, phone, tui_banner, vault
from .ast import And, Not, Op, Or, Phrase, Term
from .dialects import BUDGET, DIALECTS, Truncation, Unsupported, emit, leaves
from .hashing import canonical, hash_id
from .parser import parse

# Palette shared with gui.py so both frontends feel like one tool.
BLUE = "#8ab4f8"
GREEN = "#81c995"
RED = "#f28b82"
YELLOW = "#fdd663"
PURPLE = "#c58af9"
DIM = "#9aa0a6"
BORDER = "#3c4043"

SHELL_TIMEOUT = 60  # seconds
SHELL_MAX_LINES = 400
HISTORY_PATH = Path(os.environ.get("MOBY_DORK_HISTORY", "~/.moby_dork_history")).expanduser()
HISTORY_MAX = 1000

EXAMPLE = 'site:example.com (login OR admin) -filetype:pdf'

# name -> (usage, plain-language description, group). Order = help order.
COMMAND_INFO = {
    "/copy":   ("/copy google", "Copy one engine's version to the clipboard", "Use your query"),
    "/autosave": ("/autosave on|off", "Every query is saved automatically; turn that off/on", "Saved work"),
    "/save":   ("/save", "Save the last query again (only needed with autosave off)", "Saved work"),
    "/ast":    ("/ast", "Show how moby-dork read your query, as a tree", "Use your query"),
    "/triage": ("/triage example.com", "Find a site's subdomains and mark the noisy ones", "Find subdomains"),
    "/inject": ("/inject", "Add the noisy subdomains to your query as exclusions", "Find subdomains"),
    "/phone":  ("/phone 503-555-0100", "Check a number and get spam/business searches for it", "Check a phone number"),
    "/vault":  ("/vault [word]", "List what you've saved (optionally filter by a word)", "Saved work"),
    "/export": ("/export [file]", "Write everything you've saved to a file (NDJSON)", "Saved work"),
    "/help":   ("/help", "Show this list (F1)", "Screen"),
    "/history": ("/history", "Show your recent lines (kept between sessions)", "Screen"),
    "/clear":  ("/clear", "Clear the screen (Ctrl+L)", "Screen"),
    "/quit":   ("/quit", "Quit (Ctrl+Q)", "Screen"),
}
COMMANDS = {k: f"{u}  — {d}" for k, (u, d, _) in COMMAND_INFO.items()}


def closest_command(name: str) -> str | None:
    hit = difflib.get_close_matches(name.lower(), list(COMMANDS), n=1, cutoff=0.5)
    return hit[0] if hit else None


# =========================================================================== #
# Pure helpers (no UI) — easy to test
# =========================================================================== #
@dataclass
class Compiled:
    raw: str
    tree: object | None = None
    hash_id: str = ""
    canonical: str = ""
    tokens: int = 0
    error: str = ""
    results: dict = field(default_factory=dict)  # dialect -> (emitted, [diags])

    @property
    def ok(self) -> bool:
        return not self.error


def compile_all(raw: str) -> Compiled:
    """Compile ``raw`` into every dialect, capturing diagnostics per dialect."""
    c = Compiled(raw=raw)
    try:
        c.tree = parse(raw)
    except Exception as exc:  # LexError / ParseError
        c.error = str(exc)
        return c
    c.hash_id = hash_id(c.tree)
    c.canonical = canonical(c.tree)
    c.tokens = len(list(leaves(c.tree)))
    for d in DIALECTS:
        try:
            c.results[d] = (emit(c.tree, d), [])
        except Unsupported as exc:
            c.results[d] = ("", [f"UNSUPPORTED: {exc}"])
        except Truncation as exc:
            c.results[d] = ("", [f"TRUNCATION: {exc.requested} leaf tokens exceed budget {exc.budget}."])
    return c


def _as_text(emitted) -> str:
    return json.dumps(emitted, separators=(",", ":")) if isinstance(emitted, dict) else str(emitted)


def status_line(raw: str) -> Text:
    """The live line above the prompt: what Enter would produce, right now."""
    raw = raw.strip()
    if not raw:
        return Text("Type a search query and press Enter.  /help lists commands.", style=DIM)
    if raw.startswith("/"):
        name = raw.split()[0].lower()
        hits = [k for k in COMMANDS if k.startswith(name)]
        if not hits:
            near = closest_command(name)
            return Text(f"No command {name}." + (f" Did you mean {near}?" if near else " Type /help."),
                        style=RED)
        if len(hits) == 1:
            usage, desc, _ = COMMAND_INFO[hits[0]]
            return Text(f"{usage}  — {desc}   (Enter to run)", style=DIM)
        return Text("  ".join(hits), style=DIM)
    if raw.startswith("!"):
        return Text(f"Enter runs this in your shell: {raw[1:].strip()}", style=YELLOW)
    c = compile_all(raw)
    if not c.ok:
        return Text(f"✗ Can't read this yet: {c.error}", style=RED)
    t = Text()
    works = [d for d in DIALECTS if not c.results[d][1]]
    t.append(f"Enter → works on {len(works)} of {len(DIALECTS)}: ", style=BLUE)
    for d in DIALECTS:
        good = d in works
        t.append(f"{'✓' if good else '✗'} {d}  ", style=GREEN if good else RED)
    over = c.tokens > BUDGET
    t.append(f"· {c.tokens}/{BUDGET} words" + (" (too long)" if over else ""), style=RED if over else DIM)
    return t


def render_compiled(c: Compiled, saved: bool = False) -> Panel:
    if not c.ok:
        body = Group(
            Text(f"✗ Can't read this query: {c.error}", style=RED),
            Text(f"Example of a valid query:  {EXAMPLE}", style=DIM),
        )
        return Panel(body, title=Text(f"› {c.raw}"), title_align="left", border_style=RED)
    grid = Table.grid(padding=(0, 2))
    grid.add_column(no_wrap=True)
    grid.add_column(style=f"bold {PURPLE}", no_wrap=True)
    grid.add_column(overflow="fold")
    for d in DIALECTS:
        emitted, diags = c.results[d]
        if diags:
            grid.add_row(Text("✗", RED), d, Text(_plain_diag(diags[0]), style=RED))
        else:
            grid.add_row(Text("✓", GREEN), d, Text(_as_text(emitted), style=GREEN))
    first_ok = next((d for d in DIALECTS if not c.results[d][1]), None)
    nxt = f"Next: /copy {first_ok}" if first_ok else "No engine can run this — try removing an operator"
    kept = "✓ saved" if saved else "not saved (/save)"
    sub = Text(f"{nxt}  ·  {kept}  ·  {c.tokens}/{BUDGET} words  ·  #{c.hash_id}", style=DIM)
    return Panel(grid, title=Text(f"› {c.raw}", style="bold"), title_align="left",
                 subtitle=sub, subtitle_align="right", border_style=BLUE)


def _plain_diag(diag: str) -> str:
    """Turn backend diagnostics into plain sentences (backend text kept intact)."""
    if diag.startswith("UNSUPPORTED: "):
        return "Not possible here — " + diag[len("UNSUPPORTED: "):]
    if diag.startswith("TRUNCATION: "):
        return "Too long — " + diag[len("TRUNCATION: "):]
    return diag


def render_ast(c: Compiled) -> RichTree:
    root = RichTree(Text(f"AST · {c.raw}", style=f"bold {BLUE}"))

    def add(branch, node):
        if isinstance(node, (And, Or)):
            kind = "And" if isinstance(node, And) else "Or"
            sub = branch.add(Text(f"{kind} ({len(node.children)})",
                                  style=PURPLE if kind == "Or" else ""))
            for ch in node.children:
                add(sub, ch)
        elif isinstance(node, Not):
            add(branch.add("Not"), node.child)
        elif isinstance(node, Op):
            branch.add(Text.assemble("Op: ", (node.name, "bold"), " → ", (str(node.value), YELLOW)))
        elif isinstance(node, Phrase):
            branch.add(Text.assemble("Phrase: ", (f'"{node.value}"', GREEN)))
        elif isinstance(node, Term):
            branch.add(Text(f"Term: {node.value}"))

    add(root, c.tree)
    return root


def _boot_mark() -> Text:
    """Block-letter banner when the terminal fits it, else the one-line mark."""
    cols = shutil.get_terminal_size((80, 24)).columns
    if cols >= tui_banner.BANNER_WIDTH + 4:  # panel border + padding
        return Text(tui_banner.BANNER, style=f"bold {BLUE}", no_wrap=True)
    return Text(f"{tui_banner.GLYPH} {tui_banner.NAME}", style=f"bold {BLUE}")


def welcome_block() -> Panel:
    body = Group(
        _boot_mark(),
        Text("   " + tui_banner.SUBTITLE, style=DIM),
        Text(""),
        Text("Write one search query. moby-dork rewrites it for 6 search engines", style="bold"),
        Text("(Google, Bing, GitHub, Shodan, Censys, Elasticsearch) and tells you", style="bold"),
        Text("plainly when an engine can't do something.", style="bold"),
        Text(""),
        Text.assemble(("Try it: ", YELLOW), "type  ", (EXAMPLE, GREEN), "  and press Enter."),
        Text(""),
        Text("Every query is saved automatically (/vault lists them, /autosave off to stop).", style=DIM),
        Text("/help lists every command.  ↑ brings back your last line.", style=DIM),
    )
    return Panel(body, title="Welcome to moby-dork", title_align="left", border_style=BLUE)


def help_block() -> Panel:
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style=f"bold {BLUE}", no_wrap=True)
    grid.add_column()
    grid.add_row(Text("Start", style=f"bold {YELLOW}"), "")
    grid.add_row("any query", "Rewrite it for all 6 engines.  e.g. " + EXAMPLE)
    group = "Start"
    for name, (usage, desc, g) in COMMAND_INFO.items():
        if g != group:
            grid.add_row("", "")
            grid.add_row(Text(g, style=f"bold {YELLOW}"), "")
            group = g
        grid.add_row(usage, desc)
        if name == "/clear":
            grid.add_row("!command", "Run a shell command, e.g. !dig example.com")
    grid.add_row("", "")
    grid.add_row(Text("Keys", style=f"bold {YELLOW}"), "")
    grid.add_row("↑ / ↓", "Bring back earlier lines (kept between sessions)")
    grid.add_row("Tab / →", "Finish a command or engine name you started typing")
    grid.add_row("Esc", "Stop a running shell command, or clear the line")
    grid.add_row("Ctrl+P", "Search all actions")
    grid.add_row("", "")
    grid.add_row(Text("Words", style=f"bold {YELLOW}"), "")
    grid.add_row("operator", "a filter like site:  filetype:  intitle:")
    grid.add_row("-word", "leave this out of the results")
    grid.add_row("OR", "either one is fine, e.g. (login OR admin)")
    return Panel(grid, title="Help", title_align="left", border_style=DIM)


# =========================================================================== #
# Widgets
# =========================================================================== #
class Block(Static):
    """One item in the stream."""


class Prompt(Input):
    """Input with shell-style history on ↑ / ↓."""

    def __init__(self, **kw) -> None:
        super().__init__(**kw)
        self.history: list[str] = []
        self._hpos = 0

    def load_history(self) -> None:
        try:
            lines = HISTORY_PATH.read_text(encoding="utf-8").splitlines()
        except OSError:
            lines = []
        self.history = [ln for ln in lines if ln.strip()][-HISTORY_MAX:]
        self._hpos = len(self.history)

    def remember(self, line: str) -> None:
        if line and (not self.history or self.history[-1] != line):
            self.history.append(line)
            try:
                with HISTORY_PATH.open("a", encoding="utf-8") as fh:
                    fh.write(line.replace("\n", " ") + "\n")
            except OSError:
                pass  # history is a convenience; never block the prompt on it
        self._hpos = len(self.history)

    async def _on_key(self, event: events.Key) -> None:
        if event.key == "up" and self.history:
            self._hpos = max(0, self._hpos - 1)
            self.value = self.history[self._hpos]
            self.cursor_position = len(self.value)
            event.prevent_default()
            event.stop()
        elif event.key == "down" and self.history:
            self._hpos = min(len(self.history), self._hpos + 1)
            self.value = self.history[self._hpos] if self._hpos < len(self.history) else ""
            self.cursor_position = len(self.value)
            event.prevent_default()
            event.stop()
        else:
            await super()._on_key(event)


# =========================================================================== #
# App
# =========================================================================== #
class MobyConsoleApp(App):
    """Toad-style single-stream console for moby-dork."""

    TITLE = "moby-dork"
    SUB_TITLE = "search query builder · F1 for help"

    CSS = f"""
    Screen {{ background: #121317; color: #e0e2ec; }}
    #stream {{ height: 1fr; padding: 0 1; scrollbar-size-vertical: 1; }}
    Block {{ margin: 0 0 1 0; height: auto; }}
    Block.echo {{ color: {DIM}; margin: 0; }}
    #live {{ height: 1; padding: 0 2; background: #18191d; }}
    #prompt {{ border: tall {BORDER}; background: #121317; }}
    #prompt:focus {{ border: tall {BLUE}; }}
    """

    BINDINGS = [
        ("f1", "help", "Help"),
        ("ctrl+s", "save", "Save query"),
        ("ctrl+l", "clear", "Clear screen"),
        ("ctrl+q", "quit", "Quit"),
        ("escape", "cancel", "Stop / clear"),
    ]

    def __init__(self) -> None:
        super().__init__()
        self.last: Compiled | None = None
        self.last_exclusions: list[str] = []
        self.cwd = Path.cwd()
        self._con = None
        self.autosave = True  # same default as the CLI, which saves every compile
        self.last_shell: dict = {}  # {"cmd", "lines", "status"} of the latest !command

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield VerticalScroll(id="stream")
        yield Static(id="live")
        yield Prompt(
            placeholder="Type a search query, or /help",
            id="prompt",
            suggester=SuggestFromList(
                list(COMMANDS) + [f"/copy {d}" for d in DIALECTS], case_sensitive=False),
        )
        yield Footer()

    def on_mount(self) -> None:
        self._con = vault.connect()
        self.query_one("#prompt", Prompt).load_history()
        self.post(welcome_block())
        self.query_one("#live", Static).update(status_line(""))
        self.query_one("#prompt", Prompt).focus()

    def get_system_commands(self, screen: Screen):
        yield from super().get_system_commands(screen)
        yield SystemCommand("Save last matrix", "Save all dialects to the vault", self.action_save)
        yield SystemCommand("Clear stream", "Remove all blocks", self.action_clear)
        yield SystemCommand("Show vault", "List recent vault records", lambda: self.cmd_vault([]))
        yield SystemCommand("Export vault", "Write moby_vault_export.ndjson", lambda: self.cmd_export([]))
        yield SystemCommand("Show AST", "AST of the last query", lambda: self.cmd_ast([]))

    # ---- stream --------------------------------------------------------- #
    def post(self, renderable, classes: str = "") -> Block:
        stream = self.query_one("#stream", VerticalScroll)
        block = Block(renderable, classes=classes)
        stream.mount(block)
        stream.scroll_end(animate=False)
        return block

    def note(self, msg: str, style: str = DIM) -> None:
        self.post(Text(msg, style=style), classes="echo")

    # ---- prompt --------------------------------------------------------- #
    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "prompt":
            self.query_one("#live", Static).update(status_line(event.value))

    async def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id != "prompt":
            return
        line = event.value.strip()
        prompt = self.query_one("#prompt", Prompt)
        prompt.value = ""
        if not line:
            return
        prompt.remember(line)
        await self.dispatch_line(line)

    async def dispatch_line(self, line: str) -> None:
        if line.startswith("!"):
            self.run_shell(line[1:].strip())
        elif line.startswith("/"):
            parts = line.split()
            name, args = parts[0].lower(), parts[1:]
            handler = getattr(self, f"cmd_{name[1:]}", None)
            if name not in COMMANDS or handler is None:
                near = closest_command(name)
                self.note(f"No command {name}." + (f" Did you mean {near}?" if near else " Type /help to see them all."), RED)
            else:
                handler(args)
        else:
            self.compile_and_post(line)

    def compile_and_post(self, raw: str) -> Compiled:
        c = compile_all(raw)
        saved = False
        if c.ok:
            self.last = c
            if self.autosave:
                self._save(c)
                saved = True
        self.post(render_compiled(c, saved=saved))
        return c

    def _save(self, c: Compiled) -> None:
        for d, (emitted, diags) in c.results.items():
            vault.save(self._con, hash_id=c.hash_id, raw=c.raw, canonical=c.canonical,
                       dialect=d, emitted=emitted, diagnostics=diags)

    # ---- commands ------------------------------------------------------- #
    def cmd_help(self, args) -> None:
        self.post(help_block())

    def cmd_history(self, args) -> None:
        hist = self.query_one("#prompt", Prompt).history[-20:]
        if not hist:
            self.note("No history yet.", DIM)
            return
        t = Table.grid(padding=(0, 2))
        t.add_column(style=DIM, justify="right")
        t.add_column()
        start = len(self.query_one("#prompt", Prompt).history) - len(hist) + 1
        for i, ln in enumerate(hist, start):
            t.add_row(str(i), Text(ln))
        self.post(Panel(t, title="History · ↑ to reuse", title_align="left", border_style=DIM))

    def cmd_clear(self, args) -> None:
        self.action_clear()

    def cmd_quit(self, args) -> None:
        self.exit()

    def cmd_save(self, args) -> None:
        self.action_save()

    def cmd_autosave(self, args) -> None:
        arg = (args[0].lower() if args else "")
        if arg not in ("on", "off"):
            state = "on" if self.autosave else "off"
            self.note(f"Autosave is {state}. Use /autosave on or /autosave off.", DIM)
            return
        self.autosave = arg == "on"
        msg = ("✓ Autosave on: every query goes to your saved list." if self.autosave
               else "Autosave off: queries aren't kept until you /save.")
        self.note(msg, GREEN if self.autosave else YELLOW)
        self.sub_title = "search query builder · F1 for help" + ("" if self.autosave else " · autosave OFF")

    def cmd_ast(self, args) -> None:
        if not self.last:
            self.note(f"Type a query first, e.g. {EXAMPLE}", YELLOW)
            return
        self.post(Panel(render_ast(self.last), border_style=DIM))

    def cmd_copy(self, args) -> None:
        if not self.last:
            self.note(f"Type a query first, e.g. {EXAMPLE}", YELLOW)
            return
        d = (args[0] if args else "google").lower()
        if d not in DIALECTS:
            self.note(f"No engine called {d}. Pick one: {', '.join(DIALECTS)}", RED)
            return
        emitted, diags = self.last.results[d]
        if diags:
            works = [x for x in DIALECTS if not self.last.results[x][1]]
            alt = f" These work: {', '.join(works)}." if works else ""
            self.note(f"Can't copy {d}: {_plain_diag(diags[0])}{alt}", RED)
            return
        text = json.dumps(emitted, indent=2) if isinstance(emitted, dict) else str(emitted)
        self.copy_to_clipboard(text)
        self.note(f"✓ Copied the {d} version. Paste it into {d}.", GREEN)

    def cmd_vault(self, args) -> None:
        rows = vault.recent(self._con, limit=25, query_filter=" ".join(args))
        if not rows:
            if args:
                self.note(f"Nothing saved matches '{' '.join(args)}'.", YELLOW)
            else:
                self.note("Nothing saved yet. Type a query, then /save.", YELLOW)
            return
        t = Table(box=None, header_style=f"bold {BLUE}", pad_edge=False)
        t.add_column("saved", no_wrap=True)
        t.add_column("engine", no_wrap=True)
        t.add_column("query", overflow="ellipsis")
        for r in rows:
            em = r["emitted"]
            t.add_row(r["created_at"].replace("T", " ")[:16], r["dialect"],
                      em[:80] + ("…" if len(em) > 80 else ""))
        self.post(Panel(t, title=f"Saved · {len(rows)} item(s)", title_align="left", border_style=DIM))

    def cmd_export(self, args) -> None:
        out = Path(args[0]).expanduser() if args else self.cwd / "moby_vault_export.ndjson"
        if not out.is_absolute():
            out = self.cwd / out
        n = vault.export_ndjson(self._con, out)
        self.note(f"✓ Wrote {n} saved item(s) to {out}", GREEN)

    def cmd_triage(self, args) -> None:
        apex = next((a for a in args if not a.startswith("-")), "")
        if not apex:
            self.note("Which site? e.g. /triage example.com  (add --no-dns to skip the online check)", YELLOW)
            return
        do_dns = "--no-dns" not in args
        check = " and checking which are online" if do_dns else ""
        self.note(f"Looking up subdomains of {apex} in public certificate logs (crt.sh){check}… "
                  "this can take up to 30 seconds.", YELLOW)
        self.run_worker(self._triage(apex, do_dns), name="ct-triage", exclusive=True)

    async def _triage(self, apex: str, do_dns: bool) -> None:
        try:
            records = await asyncio.to_thread(ct_triage.triage, apex, do_dns, ct_triage.MAX_EXCLUDE)
        except Exception as exc:
            self.note(f"Couldn't look up {apex}: {exc}. Check the spelling or your connection.", RED)
            return
        self.last_exclusions = ct_triage.exclusion_list(records, cap=ct_triage.MAX_EXCLUDE)
        if not records:
            self.note(f"No subdomains found for {apex} (or crt.sh didn't answer — try again in a minute).", YELLOW)
            return
        t = Table(box=None, header_style=f"bold {BLUE}", pad_edge=False)
        t.add_column("subdomain")
        t.add_column("online?")
        t.add_column("type")
        for r in records:
            t.add_row(r.host,
                      Text("✓ yes", GREEN) if r.resolves else Text("✗ no", RED),
                      Text("noise (dev/test/mail…)", YELLOW) if r.category == "noise" else Text("main (prod)"))
        if self.last_exclusions:
            foot = Text.assemble(
                ("/inject", f"bold {BLUE}"),
                f" will add {len(self.last_exclusions)} of these to your query as exclusions: ",
                (" ".join(f"-site:{h}" for h in self.last_exclusions), DIM),
            )
        else:
            foot = Text("Nothing to exclude.", style=DIM)
        self.post(Panel(Group(t, Text(""), foot), title=f"Subdomains of {apex} · {len(records)} found",
                        title_align="left", border_style=PURPLE))

    def cmd_phone(self, args) -> None:
        if not args:
            self.note("Which number? e.g. /phone 503-555-0100", YELLOW)
            return
        try:
            r = phone.check(" ".join(args))
        except phone.PhoneError as exc:
            self.note(f"✗ {exc}", RED)
            return
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style=f"bold {PURPLE}", no_wrap=True)
        grid.add_column(overflow="fold")
        grid.add_row("valid", Text("✓ yes", GREEN) if r.valid else Text("✗ no", RED))
        grid.add_row("area", Text(r.area or "unknown"))
        grid.add_row("line type", Text(r.line_type))
        grid.add_row("carrier", Text(r.carrier or "unknown"))
        for note in r.notes:
            grid.add_row("note", Text(note, style=DIM))
        for label, query in r.queries.items():
            grid.add_row(label, Text(query, style=GREEN))
        self.post(Panel(grid, title=Text(f"Phone · {r.international}"), title_align="left",
                        subtitle=Text("Paste a query below to compile it", style=DIM) if r.queries else None,
                        subtitle_align="right", border_style=PURPLE))

    def cmd_inject(self, args) -> None:
        if not self.last_exclusions:
            self.note("Nothing to add yet. First run /triage example.com", YELLOW)
            return
        if not self.last:
            self.note(f"Type a query first (e.g. {EXAMPLE}), then /inject.", YELLOW)
            return
        tokens = [f"-site:{h}" for h in self.last_exclusions]
        additions = [t for t in tokens if t not in self.last.raw]
        if not additions:
            self.note("Those exclusions are already in your query.", DIM)
            return
        self.note(f"✓ Added {len(additions)} exclusion(s) to your query:", GREEN)
        new_raw = f"{self.last.raw} {' '.join(additions)}"
        self.query_one("#prompt", Prompt).remember(new_raw)
        self.compile_and_post(new_raw)

    # ---- shell passthrough --------------------------------------------- #
    def run_shell(self, cmd: str) -> None:
        if not cmd:
            self.note("Type a shell command after !, e.g. !dig example.com", YELLOW)
            return
        try:
            argv = shlex.split(cmd)
        except ValueError:
            argv = []
        if argv and argv[0] == "cd":
            target = Path(argv[1]).expanduser() if len(argv) > 1 else Path.home()
            target = (self.cwd / target).resolve()
            if target.is_dir():
                self.cwd = target
                self.note(f"Now in {self.cwd}", DIM)
            else:
                self.note(f"No folder called {target}", RED)
            return
        self.run_worker(self._shell(cmd), name="shell")

    async def _shell(self, cmd: str) -> None:
        """Run ``cmd``, streaming output into one block; Esc cancels it."""
        title = Text(f"$ {cmd}", style=f"bold {YELLOW}")
        lines: list[str] = []
        block = self.post(Panel(Text("running… (Esc to stop)", style=DIM), title=title,
                                title_align="left", border_style=YELLOW))

        self.last_shell = {"cmd": cmd, "lines": lines, "status": "running"}

        def draw(sub: Text, border: str) -> None:
            self.last_shell["status"] = sub.plain
            shown = lines[:SHELL_MAX_LINES]
            if len(lines) > SHELL_MAX_LINES:
                shown = shown + [f"… ({len(lines) - SHELL_MAX_LINES} more lines cut)"]
            body = Text.from_ansi("\n".join(shown)) if shown else Text("(no output)", style=DIM)
            block.update(Panel(body, title=title, title_align="left", subtitle=sub,
                               subtitle_align="right", border_style=border))
            self.query_one("#stream", VerticalScroll).scroll_end(animate=False)

        proc = None
        try:
            proc = await asyncio.create_subprocess_shell(
                cmd, cwd=self.cwd, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT, stdin=asyncio.subprocess.DEVNULL,
                env={**os.environ, "TERM": "dumb"},
            )

            async def pump() -> None:
                assert proc.stdout is not None
                async for raw in proc.stdout:
                    lines.append(raw.decode(errors="replace").rstrip("\n"))
                    draw(Text("running… (Esc to stop)", style=DIM), YELLOW)
                await proc.wait()

            await asyncio.wait_for(pump(), timeout=SHELL_TIMEOUT)
        except asyncio.TimeoutError:
            proc.kill()
            draw(Text(f"✗ stopped after {SHELL_TIMEOUT}s", style=RED), RED)
            return
        except asyncio.CancelledError:
            if proc and proc.returncode is None:
                proc.kill()
            draw(Text("✗ stopped (Esc)", style=RED), RED)
            raise
        except Exception as exc:
            lines.append(str(exc))
            draw(Text("✗ couldn't run", style=RED), RED)
            return
        code = proc.returncode
        draw(Text("✓ done" if code == 0 else f"✗ failed (exit {code})",
                  style=GREEN if code == 0 else RED), BORDER if code == 0 else RED)

    # ---- actions -------------------------------------------------------- #
    def action_save(self) -> None:
        if not self.last:
            self.note(f"Nothing to save yet. Type a query first, e.g. {EXAMPLE}", YELLOW)
            return
        c = self.last
        self._save(c)
        self.note(f"✓ Saved all {len(c.results)} versions. /vault shows your saved list.", GREEN)

    def action_cancel(self) -> None:
        running = [w for w in self.workers if w.name == "shell" and w.is_running]
        if running:
            for w in running:
                w.cancel()
            return
        self.query_one("#prompt", Prompt).value = ""

    def action_clear(self) -> None:
        self.query_one("#stream", VerticalScroll).remove_children()

    def action_help(self) -> None:
        self.post(help_block())


def main() -> None:
    MobyConsoleApp().run()


if __name__ == "__main__":
    main()
