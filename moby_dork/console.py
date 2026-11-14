"""Toad-style console for moby-dork, built with Textual.

One scrolling stream of output blocks, one prompt docked at the bottom
(modelled on Will McGugan's Toad). It wraps the same decoupled backend as
``gui.py`` (parser / dialects / hashing / ct_triage / vault) without
modifying it.

What you type at the prompt:

    site:x.io (login OR admin)    compile a query -> all 6 dialects
    /triage example.edu           CT subdomain triage (crt.sh + DNS)
    /inject                       add triage exclusions to the last query
    !dig example.edu              run a shell command, output in the stream
    /help                         everything else

Run:  moby-dork-console      (or: moby-dork console, python -m moby_dork.console)
"""
from __future__ import annotations

import asyncio
import json
import os
import shlex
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

from . import ct_triage, vault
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

COMMANDS = {
    "/help": "show this list",
    "/triage": "/triage <apex> [--no-dns]  CT subdomain triage via crt.sh",
    "/inject": "append the last triage exclusions to the last query",
    "/save": "save the last compiled matrix to the vault (also Ctrl+S)",
    "/copy": "/copy <dialect>  copy one dialect of the last query",
    "/ast": "show the AST of the last query",
    "/vault": "/vault [filter]  list recent vault records",
    "/export": "/export [path]  export the vault to NDJSON",
    "/clear": "clear the stream (also Ctrl+L)",
    "/quit": "quit (also Ctrl+Q)",
}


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
        return Text("type a query, /command, or !shell", style=DIM)
    if raw.startswith("/"):
        name = raw.split()[0]
        hits = [k for k in COMMANDS if k.startswith(name)]
        if not hits:
            return Text(f"unknown command {name} — /help", style=RED)
        return Text(COMMANDS[hits[0]] if len(hits) == 1 else "  ".join(hits), style=DIM)
    if raw.startswith("!"):
        return Text(f"shell › {raw[1:].strip()}", style=YELLOW)
    c = compile_all(raw)
    if not c.ok:
        return Text(f"✗ parse error: {c.error}", style=RED)
    t = Text()
    t.append(f"{c.tokens}/{BUDGET} tokens", style=RED if c.tokens > BUDGET else BLUE)
    t.append(f"  #{c.hash_id}  ", style=DIM)
    for d in DIALECTS:
        good = not c.results[d][1]
        t.append(f"{d} {'✓' if good else '✗'}  ", style=GREEN if good else RED)
    return t


def render_compiled(c: Compiled) -> Panel:
    if not c.ok:
        return Panel(Text(f"parse error: {c.error}", style=RED),
                     title=Text(f"› {c.raw}"), title_align="left", border_style=RED)
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style=f"bold {PURPLE}", no_wrap=True)
    grid.add_column(overflow="fold")
    for d in DIALECTS:
        emitted, diags = c.results[d]
        if diags:
            grid.add_row(d, Text("; ".join(diags), style=RED))
        else:
            grid.add_row(d, Text(_as_text(emitted), style=GREEN))
    sub = Text(f"#{c.hash_id} · {c.tokens}/{BUDGET} tokens · /save /copy <dialect> /ast", style=DIM)
    return Panel(grid, title=Text(f"› {c.raw}", style="bold"), title_align="left",
                 subtitle=sub, subtitle_align="right", border_style=BLUE)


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


def help_block() -> Panel:
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style=f"bold {BLUE}", no_wrap=True)
    grid.add_column()
    grid.add_row("<query>", "compile into all 6 dialects (live preview above the prompt)")
    grid.add_row("!<cmd>", "run a shell command; !cd <dir> changes directory")
    for k, v in COMMANDS.items():
        grid.add_row(k, v)
    grid.add_row("", "")
    grid.add_row("↑ / ↓", "prompt history")
    grid.add_row("Tab / →", "accept command suggestion")
    grid.add_row("Ctrl+P", "command palette")
    return Panel(grid, title="moby-dork console", title_align="left", border_style=DIM)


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

    def remember(self, line: str) -> None:
        if line and (not self.history or self.history[-1] != line):
            self.history.append(line)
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
    SUB_TITLE = "console · /help"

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
        ("ctrl+s", "save", "Save"),
        ("ctrl+l", "clear", "Clear"),
        ("f1", "help", "Help"),
        ("ctrl+q", "quit", "Quit"),
    ]

    def __init__(self) -> None:
        super().__init__()
        self.last: Compiled | None = None
        self.last_exclusions: list[str] = []
        self.cwd = Path.cwd()
        self._con = None

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield VerticalScroll(id="stream")
        yield Static(id="live")
        yield Prompt(
            placeholder="query · /command · !shell",
            id="prompt",
            suggester=SuggestFromList(list(COMMANDS), case_sensitive=False),
        )
        yield Footer()

    def on_mount(self) -> None:
        self._con = vault.connect()
        self.post(help_block())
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
                self.note(f"unknown command {name} — try /help", RED)
            else:
                handler(args)
        else:
            self.compile_and_post(line)

    def compile_and_post(self, raw: str) -> Compiled:
        c = compile_all(raw)
        if c.ok:
            self.last = c
        self.post(render_compiled(c))
        return c

    # ---- commands ------------------------------------------------------- #
    def cmd_help(self, args) -> None:
        self.post(help_block())

    def cmd_clear(self, args) -> None:
        self.action_clear()

    def cmd_quit(self, args) -> None:
        self.exit()

    def cmd_save(self, args) -> None:
        self.action_save()

    def cmd_ast(self, args) -> None:
        if not self.last:
            self.note("no query yet", YELLOW)
            return
        self.post(Panel(render_ast(self.last), border_style=DIM))

    def cmd_copy(self, args) -> None:
        if not self.last:
            self.note("no query yet", YELLOW)
            return
        d = (args[0] if args else "google").lower()
        if d not in DIALECTS:
            self.note(f"unknown dialect {d} — one of: {', '.join(DIALECTS)}", RED)
            return
        emitted, diags = self.last.results[d]
        if diags:
            self.note(f"{d}: nothing to copy ({diags[0]})", RED)
            return
        text = json.dumps(emitted, indent=2) if isinstance(emitted, dict) else str(emitted)
        self.copy_to_clipboard(text)
        self.note(f"copied {d} to clipboard", GREEN)

    def cmd_vault(self, args) -> None:
        rows = vault.recent(self._con, limit=25, query_filter=" ".join(args))
        if not rows:
            self.note("vault is empty" + (f" for '{' '.join(args)}'" if args else ""), YELLOW)
            return
        t = Table(box=None, header_style=f"bold {BLUE}", pad_edge=False)
        for col in ("hash", "dialect", "emitted", "created"):
            t.add_column(col, overflow="ellipsis", no_wrap=col != "emitted")
        for r in rows:
            em = r["emitted"]
            t.add_row(r["hash_id"], r["dialect"], em[:80] + ("…" if len(em) > 80 else ""), r["created_at"])
        self.post(Panel(t, title=f"vault · {len(rows)} record(s)", title_align="left", border_style=DIM))

    def cmd_export(self, args) -> None:
        out = Path(args[0]).expanduser() if args else self.cwd / "moby_vault_export.ndjson"
        if not out.is_absolute():
            out = self.cwd / out
        n = vault.export_ndjson(self._con, out)
        self.note(f"exported {n} record(s) → {out}", GREEN)

    def cmd_triage(self, args) -> None:
        apex = next((a for a in args if not a.startswith("-")), "")
        if not apex:
            self.note("usage: /triage <apex> [--no-dns]", YELLOW)
            return
        do_dns = "--no-dns" not in args
        self.note(f"triaging {apex} via crt.sh (DNS pre-flight: {'on' if do_dns else 'off'})…", YELLOW)
        self.run_worker(self._triage(apex, do_dns), name="ct-triage", exclusive=True)

    async def _triage(self, apex: str, do_dns: bool) -> None:
        try:
            records = await asyncio.to_thread(ct_triage.triage, apex, do_dns, ct_triage.MAX_EXCLUDE)
        except Exception as exc:
            self.note(f"triage failed: {exc}", RED)
            return
        self.last_exclusions = ct_triage.exclusion_list(records, cap=ct_triage.MAX_EXCLUDE)
        t = Table(box=None, header_style=f"bold {BLUE}", pad_edge=False)
        t.add_column("host")
        t.add_column("resolves")
        t.add_column("category")
        for r in records:
            t.add_row(r.host,
                      Text("yes", GREEN) if r.resolves else Text("no", RED),
                      Text(r.category, YELLOW if r.category == "noise" else ""))
        foot = (Text("exclusions: " + " ".join(f"-site:{h}" for h in self.last_exclusions)
                     + "  · /inject to add", style=DIM)
                if self.last_exclusions else Text("no exclusions (crt.sh empty or unreachable)", style=DIM))
        self.post(Panel(Group(t, Text(""), foot), title=f"CT triage · {apex} · {len(records)} host(s)",
                        title_align="left", border_style=PURPLE))

    def cmd_inject(self, args) -> None:
        if not self.last_exclusions:
            self.note("nothing to inject — run /triage <apex> first", YELLOW)
            return
        if not self.last:
            self.note("no query to inject into — type a query first", YELLOW)
            return
        tokens = [f"-site:{h}" for h in self.last_exclusions]
        additions = [t for t in tokens if t not in self.last.raw]
        if not additions:
            self.note("exclusions already in the last query", DIM)
            return
        self.note(f"injected {len(additions)} exclusion token(s)", GREEN)
        new_raw = f"{self.last.raw} {' '.join(additions)}"
        self.query_one("#prompt", Prompt).remember(new_raw)
        self.compile_and_post(new_raw)

    # ---- shell passthrough --------------------------------------------- #
    def run_shell(self, cmd: str) -> None:
        if not cmd:
            self.note("usage: !<command>", YELLOW)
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
                self.note(f"cwd → {self.cwd}", DIM)
            else:
                self.note(f"cd: no such directory: {target}", RED)
            return
        self.run_worker(self._shell(cmd), name="shell")

    async def _shell(self, cmd: str) -> None:
        title = Text(f"$ {cmd}", style=f"bold {YELLOW}")
        try:
            proc = await asyncio.create_subprocess_shell(
                cmd, cwd=self.cwd, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT, env={**os.environ, "TERM": "dumb"},
            )
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=SHELL_TIMEOUT)
            code = proc.returncode
        except asyncio.TimeoutError:
            proc.kill()
            self.post(Panel(Text(f"timed out after {SHELL_TIMEOUT}s", style=RED),
                            title=title, title_align="left", border_style=RED))
            return
        except Exception as exc:
            self.post(Panel(Text(str(exc), style=RED), title=title, title_align="left", border_style=RED))
            return
        lines = out.decode(errors="replace").rstrip().splitlines()
        if len(lines) > SHELL_MAX_LINES:
            lines = lines[:SHELL_MAX_LINES] + [f"… ({len(lines) - SHELL_MAX_LINES} more lines cut)"]
        body = Text.from_ansi("\n".join(lines)) if lines else Text("(no output)", style=DIM)
        self.post(Panel(body, title=title, title_align="left",
                        subtitle=Text(f"exit {code}", style=GREEN if code == 0 else RED),
                        subtitle_align="right", border_style=BORDER if code == 0 else RED))

    # ---- actions -------------------------------------------------------- #
    def action_save(self) -> None:
        if not self.last:
            self.note("nothing to save — type a query first", YELLOW)
            return
        c = self.last
        for d, (emitted, diags) in c.results.items():
            vault.save(self._con, hash_id=c.hash_id, raw=c.raw, canonical=c.canonical,
                       dialect=d, emitted=emitted, diagnostics=diags)
        self.note(f"saved {len(c.results)} dialects (#{c.hash_id}) to the vault", GREEN)

    def action_clear(self) -> None:
        self.query_one("#stream", VerticalScroll).remove_children()

    def action_help(self) -> None:
        self.post(help_block())


def main() -> None:
    MobyConsoleApp().run()


if __name__ == "__main__":
    main()
