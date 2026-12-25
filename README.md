# moby-dork

> **[Early Development]** This project is still being built and tested. Features,
> results and documentation may change. Check anything important against the
> original source before relying on it.

Deterministic reconnaissance query compiler, dialect translator, and audit vault.

moby-dork parses a neutral search query into an AST, hashes it deterministically,
and compiles it into multiple search dialects (Google, Bing, GitHub, Shodan,
Censys, Elasticsearch). It ships two frontends:

- **CLI** — `moby-dork` (see `moby_dork/cli.py`), the headless/pipeline tool.
- **TUI** — `moby-dork-tui`, an interactive Textual terminal UI (below).
- **Console** — `moby-dork-console`, a Toad-style single-stream terminal UI (below).

---

## Terminal UI (TUI)

An interactive, dark-mode terminal interface built with
[Textual](https://textual.textualize.io/) that wraps the compiler backend
(`parser` / `dialects` / `hashing` / `ct_triage` / `vault`) without modifying it.

### Install & run

```bash
# from the repo root, in your virtualenv
pip install -e ".[gui]"     # installs Textual
moby-dork-tui               # launch

# equivalent, without the console script:
python -m moby_dork.gui     # (python -m moby_dork.tui also works)
```

Requires Python ≥ 3.10 and `textual>=0.60`.

### Views

**1. Dork Studio** — compile a query live.

- Type in the query box; the AST, token budget, and all six dialect panels
  update on every keystroke.
- **AST tree** shows the neutral structure (`And` / `Or` / `Not` / `Op` /
  `Phrase` / `Term`).
- **Token meter** tracks leaf count against the 32-token budget.
- **Dialect matrix** renders each target. A panel turns red and shows a
  diagnostic instead of crashing when the query can't be compiled:
  - `UNSUPPORTED: …` — an operator (or `OR`) the target can't express
    (e.g. `site:` on GitHub, `OR` on Shodan).
  - `TRUNCATION: …` — the query exceeds the 32-leaf budget.
- Per-panel **Copy** (to clipboard) and **Save** (one dialect to the vault).
- `Ctrl+S` saves the whole matrix (all dialects) to the vault at once.

**2. CT Subdomain Triage** — passive subdomain discovery.

- Enter an apex domain (e.g. `example.edu`) and **Run Triage**.
- Pulls Certificate Transparency records from crt.sh on a background worker, so
  the UI never freezes.
- **DNS pre-flight** toggle: when on, each host is resolved locally
  (`socket.getaddrinfo`) and marked *resolves: yes/no*.
- Each host is categorized **noise** (dev/stage/vpn/mail/… prefixes) or
  **prod** via a prefix heuristic.
- **Inject into Query** appends up to 5 `-site:<host>` exclusion tokens to the
  Dork Studio query — noise hosts only (resolving ones first); prod hosts are
  never excluded.

**3. Vault Records** — browse compilation history.

- Lists saved records (hash, dialect, emitted query, timestamp) from
  `dork_vault.db` (table `vault_records`).
- **Filter** box matches raw-query or dialect substrings.
- Select a row to preview its raw query, canonical AST, emitted output, and
  recorded diagnostics.
- **Export NDJSON** streams every record to `moby_vault_export.ndjson` in the
  current directory.

### Key bindings

| Key      | Action                         |
|----------|--------------------------------|
| `Ctrl+S` | Save current matrix to vault   |
| `F5`     | Refresh the vault table        |
| `q`      | Quit                           |

## Console (Toad-style)

A second Textual frontend modelled on [Toad](https://github.com/batrachianai/toad):
one scrolling stream of output blocks and one prompt docked at the bottom.

```bash
pip install -e ".[gui]"
moby-dork-console           # or: moby-dork console / python -m moby_dork.console
```

At the prompt:

| You type                     | What happens                                            |
|------------------------------|---------------------------------------------------------|
| a query                      | compiles into all 6 dialects as one block and saves it to the vault (like the CLI) |
| `/autosave on\|off`          | turn automatic saving off/on for this session (`/save` saves by hand) |
| `/triage <apex> [--no-dns]`  | CT subdomain triage (crt.sh + DNS) in the background    |
| `/phone <number>`            | offline phone check with spam/business/government queries |
| `/inject`                    | appends the triage exclusions to the last query          |
| `/save`, `/copy <dialect>`   | save the last matrix to the vault / copy one dialect    |
| `/ast`, `/vault [filter]`    | AST of the last query / recent vault records            |
| `/export [path]`, `/clear`   | NDJSON export / clear the stream                        |
| `!<cmd>`                     | runs a shell command; output streams into the stream (`!cd` works, `Esc` stops it) |
| `/history`                   | your recent lines; history is kept in `~/.moby_dork_history` (override with `MOBY_DORK_HISTORY`) |

The line above the prompt previews the result live as you type (token count,
hash, ✓/✗ per dialect, or the parse error). `↑`/`↓` walk prompt history,
`Tab`/`→` complete a command or `/copy <engine>`, `Esc` stops a running
shell command or clears the line, `Ctrl+P` opens the command palette,
`Ctrl+S` saves, `Ctrl+L` clears, `Ctrl+Q` quits.

Shell commands run with a 60-second timeout and output is capped at 400 lines.

### Phone check

```bash
moby-dork phone "(503) 986-1000"          # add --json for pipelines
moby-dork phone "020 7946 0018" --region GB
```

In the console: `/phone 503-986-1000`.

The check runs offline using Google's libphonenumber data (`phonenumbers`): valid
or not, area, line type, timezone, and original carrier where the data has one.
US and Canadian numbers have no offline carrier and usually read "landline or
mobile". It also prints queries for spam reports, business listings and
government listings. It does not build people-search or social-profile queries.
Phone checks are not saved to the vault; a query you compile from one is saved
as usual, and the console keeps typed lines in its history file.

### Query grammar

A query is a boolean expression over leaves. Implicit **AND** binds tighter than
**OR**; parentheses group; a leading `-` negates the next factor or group.

```
query   := or_expr
or_expr := and_expr ( OR and_expr )*        # "OR" or "|"
and_expr:= factor+                          # whitespace = implicit AND
factor  := '-'? ( '(' or_expr ')' | leaf )
leaf    := key:value | key:"quoted value" | "phrase" | term
```

Examples:

```text
site:example.edu "threat model" -filetype:pdf
site:x.io (login OR admin) -filetype:pdf
intitle:"index of" -(test OR staging)
```

Operator support is per-dialect (unsupported operators raise a diagnostic rather
than being silently dropped). Hashing is order-independent: `a OR b` and `b OR a`
produce the same `hash_id`.

### Architecture note

The TUI depends only on the decoupled backend modules and never touches the
legacy `cli.py` engine. The two frontends share the same on-disk
`dork_vault.db` file but use separate tables, so they don't collide.

### Tests

```bash
pip install -e ".[dev]"
pytest tests/test_backend.py -q
```

---

## License

Proprietary — all rights reserved. See `LICENSE`.
