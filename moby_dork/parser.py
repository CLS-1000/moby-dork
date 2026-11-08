"""Parse a raw query string into the neutral AST.

Grammar (implicit AND binds tighter than OR):

    query   := or_expr
    or_expr := and_expr ( OR and_expr )*
    and_expr:= factor+
    factor  := neg? ( '(' or_expr ')' | leaf )
    leaf    := op | phrase | term

Single-child And/Or are collapsed so trivial queries stay flat and hash stably.
"""
from __future__ import annotations

import re

from .ast import And, Node, Not, Op, Or, Phrase, Term
from .lexer import LexError, Token, tokenize

__all__ = ["parse", "ParseError"]


class ParseError(SyntaxError):
    """Raised when tokens cannot be assembled into a valid AST."""


# A bareword that is really an operator key with a missing value, e.g. "site:".
_DANGLING_OP = re.compile(r"^[A-Za-z_][\w.-]*:$")


class _Parser:
    def __init__(self, tokens: list[Token]):
        self.toks = tokens
        self.i = 0

    def _peek(self) -> Token | None:
        return self.toks[self.i] if self.i < len(self.toks) else None

    def _next(self) -> Token:
        tok = self.toks[self.i]
        self.i += 1
        return tok

    def parse(self) -> Node:
        node = self._or_expr()
        if self._peek() is not None:
            raise ParseError(f"Unexpected trailing token: {self._peek().kind}")
        return node

    def _or_expr(self) -> Node:
        parts = [self._and_expr()]
        while (tok := self._peek()) is not None and tok.kind == "or":
            self._next()
            parts.append(self._and_expr())
        return parts[0] if len(parts) == 1 else Or(tuple(parts))

    def _and_expr(self) -> Node:
        parts: list[Node] = []
        while (tok := self._peek()) is not None and tok.kind not in ("or", "rparen"):
            parts.append(self._factor())
        if not parts:
            raise ParseError("Expected a search term.")
        return parts[0] if len(parts) == 1 else And(tuple(parts))

    def _factor(self) -> Node:
        negate = False
        if (tok := self._peek()) is not None and tok.kind == "neg":
            self._next()
            negate = True
        tok = self._peek()
        if tok is None:
            raise ParseError("Dangling '-' with nothing to negate.")
        if tok.kind == "lparen":
            self._next()
            inner = self._or_expr()
            close = self._peek()
            if close is None or close.kind != "rparen":
                raise ParseError("Missing ')'.")
            self._next()
            node: Node = inner
        else:
            node = self._leaf(self._next())
        return Not(node) if negate else node

    def _leaf(self, tok: Token) -> Node:
        if tok.kind == "op":
            if tok.value == "":
                raise ParseError(f"Operator '{tok.name}:' has an empty value.")
            return Op(tok.name, tok.value)
        if tok.kind == "phrase":
            return Phrase(tok.value)
        if tok.kind == "term":
            if _DANGLING_OP.match(tok.value):
                raise ParseError(f"Operator '{tok.value}' has an empty value.")
            return Term(tok.value)
        raise ParseError(f"Unexpected token: {tok.kind}")


def parse(raw: str) -> Node:
    """Raw query string -> AST. Raises ParseError/LexError on bad input."""
    if not raw or not raw.strip():
        raise ParseError("Empty query.")
    try:
        toks = tokenize(raw)
    except LexError:
        raise
    if not toks:
        raise ParseError("Query contains no tokens.")
    return _Parser(toks).parse()
