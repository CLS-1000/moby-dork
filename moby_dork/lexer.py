"""Tokenizer for moby-dork query strings.

Emits a flat stream of structural tokens for the recursive-descent parser:
leaves (``op`` / ``phrase`` / ``term``), boolean ``or``, grouping ``lparen`` /
``rparen``, and a ``neg`` marker for a leading ``-``. Raises ``LexError`` on
structurally broken input (unterminated quote / unbalanced parens).
"""
from __future__ import annotations

import re
from dataclasses import dataclass

__all__ = ["Token", "tokenize", "LexError"]


class LexError(SyntaxError):
    """Raised when the raw query cannot be tokenized."""


@dataclass(frozen=True)
class Token:
    kind: str          # "op" | "phrase" | "term" | "or" | "lparen" | "rparen" | "neg"
    name: str = ""     # op key (lowercased) for kind == "op"
    value: str = ""    # op value / phrase / term text


# A single leaf, scanned after any '-' and '(' punctuation is peeled off:
#   key:"quoted value" | key:value | "quoted phrase" | bareword
_LEAF_RE = re.compile(
    r"""
        (?P<opq>[A-Za-z_][\w.-]*):"(?P<opqv>[^"]*)"    # key:"quoted"
      | (?P<op>[A-Za-z_][\w.-]*):(?P<opv>[^\s"()]+)    # key:value
      | "(?P<phrase>[^"]*)"                            # "quoted phrase"
      | (?P<term>[^\s"()|]+)                           # bareword
    """,
    re.VERBOSE,
)


def _check_balance(raw: str) -> None:
    if raw.count('"') % 2 != 0:
        raise LexError("Unterminated double-quote in query.")
    depth = 0
    for ch in raw:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                raise LexError("Unbalanced ')' with no matching '('.")
    if depth > 0:
        raise LexError(f"{depth} unclosed '(' in query.")


def tokenize(raw: str) -> list[Token]:
    _check_balance(raw)
    tokens: list[Token] = []
    pos, n = 0, len(raw)
    while pos < n:
        ch = raw[pos]
        if ch.isspace():
            pos += 1
            continue
        if ch == "(":
            tokens.append(Token("lparen"))
            pos += 1
            continue
        if ch == ")":
            tokens.append(Token("rparen"))
            pos += 1
            continue
        if ch == "-":
            tokens.append(Token("neg"))
            pos += 1
            continue
        if ch == "|":
            tokens.append(Token("or"))
            pos += 1
            continue
        # Bare "OR" / "or" as a word (only when standalone).
        if raw[pos:pos + 2].upper() == "OR" and (
            pos + 2 >= n or raw[pos + 2].isspace() or raw[pos + 2] in "()"
        ):
            tokens.append(Token("or"))
            pos += 2
            continue

        m = _LEAF_RE.match(raw, pos)
        if not m or m.end() == pos:
            raise LexError(f"Unparseable token near column {pos}: {raw[pos:pos+12]!r}")
        pos = m.end()
        if m.group("opq") is not None:
            tokens.append(Token("op", m.group("opq").lower(), m.group("opqv")))
        elif m.group("op") is not None:
            tokens.append(Token("op", m.group("op").lower(), m.group("opv")))
        elif m.group("phrase") is not None:
            tokens.append(Token("phrase", "", m.group("phrase")))
        else:
            tokens.append(Token("term", "", m.group("term")))
    return tokens
