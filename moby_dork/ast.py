"""Neutral AST node types for moby-dork.

These are engine-agnostic. The parser produces them, the dialect compiler
consumes them, and the hasher serializes them deterministically. No node here
knows anything about Google, Shodan, Elasticsearch, etc.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Union

__all__ = ["Node", "Term", "Phrase", "Op", "Not", "And", "Or", "is_leaf"]


@dataclass(frozen=True)
class Term:
    """A bare keyword token, e.g. ``backup``."""

    value: str

    def to_canon(self) -> dict:
        return {"t": "term", "v": self.value}


@dataclass(frozen=True)
class Phrase:
    """A quoted exact phrase, e.g. ``"index of /"``."""

    value: str

    def to_canon(self) -> dict:
        return {"t": "phrase", "v": self.value}


@dataclass(frozen=True)
class Op:
    """An operator token, e.g. ``site:example.edu`` -> Op("site", "example.edu")."""

    name: str
    value: str

    def to_canon(self) -> dict:
        return {"t": "op", "n": self.name, "v": self.value}


@dataclass(frozen=True)
class Not:
    """Negation of a single child leaf (``-filetype:pdf``)."""

    child: "Node"

    def to_canon(self) -> dict:
        return {"t": "not", "c": self.child.to_canon()}


@dataclass(frozen=True)
class And:
    """Implicit conjunction of children. moby-dork queries are an AND of leaves."""

    children: tuple = field(default_factory=tuple)

    def to_canon(self) -> dict:
        # Sort children by their serialized form so logically-identical queries
        # written in a different order hash to the same id.
        import json

        kids = sorted(
            (c.to_canon() for c in self.children),
            key=lambda d: json.dumps(d, sort_keys=True, separators=(",", ":")),
        )
        return {"t": "and", "c": kids}


@dataclass(frozen=True)
class Or:
    """Disjunction of children: ``(a OR b)``."""

    children: tuple = field(default_factory=tuple)

    def to_canon(self) -> dict:
        import json

        kids = sorted(
            (c.to_canon() for c in self.children),
            key=lambda d: json.dumps(d, sort_keys=True, separators=(",", ":")),
        )
        return {"t": "or", "c": kids}


Node = Union[Term, Phrase, Op, Not, And, Or]


def is_leaf(node: "Node") -> bool:
    return isinstance(node, (Term, Phrase, Op))
