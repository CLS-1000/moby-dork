"""Compile the neutral AST into target search dialects.

Strict boundary rules:
  * An operator not valid for a target raises ``Unsupported`` (terms are never
    silently dropped).
  * A query whose leaf count exceeds ``BUDGET`` (32) raises ``Truncation``.

Targets: google, bing, github, shodan, censys, elasticsearch.
The first five emit strings; elasticsearch emits a Query-DSL ``dict``.
"""
from __future__ import annotations

from typing import Iterator, List, Tuple

from .ast import And, Node, Not, Op, Or, Phrase, Term, is_leaf

__all__ = [
    "BUDGET",
    "DIALECTS",
    "Unsupported",
    "Truncation",
    "leaves",
    "walk",
    "emit",
]

BUDGET = 32
DIALECTS = ["google", "bing", "github", "shodan", "censys", "elasticsearch"]


class Unsupported(Exception):
    """Operator/construct not representable in the target dialect."""


class Truncation(Exception):
    """Query exceeds the per-dialect token budget."""

    def __init__(self, requested: int, budget: int = BUDGET):
        self.requested = requested
        self.budget = budget
        super().__init__(
            f"Query has {requested} leaf tokens; dialect budget is {budget}."
        )


# --------------------------------------------------------------------------- #
# AST traversal
# --------------------------------------------------------------------------- #
def walk(node: Node) -> Iterator[Tuple[bool, Node]]:
    """Yield (negate, leaf) pairs for every leaf under ``node``."""
    if isinstance(node, (And, Or)):
        for child in node.children:
            yield from walk(child)
    elif isinstance(node, Not):
        for neg, leaf in walk(node.child):
            yield (not neg, leaf)
    elif is_leaf(node):
        yield (False, node)


def leaves(node: Node) -> Iterator[Node]:
    """Yield every leaf node (negation-stripped). Used by the token meter."""
    for _neg, leaf in walk(node):
        yield leaf


def _check_budget(pairs: List[Tuple[bool, Node]]) -> None:
    if len(pairs) > BUDGET:
        raise Truncation(requested=len(pairs))


def _needs_quotes(value: str) -> bool:
    return any(c.isspace() for c in value)


def _q(value: str) -> str:
    return f'"{value}"' if _needs_quotes(value) or not value else value


# --------------------------------------------------------------------------- #
# String dialects
# --------------------------------------------------------------------------- #
# Per-dialect operator capability. Value is a renderer(value) -> str for the
# operator body (without negation prefix). Missing key => Unsupported.
_GOOGLE_OPS = {
    op: (lambda v, o=op: f"{o}:{_q(v)}")
    for op in ("site", "filetype", "ext", "inurl", "intitle",
               "intext", "allinurl", "allintitle", "cache", "related")
}

_BING_OPS = {
    "site": lambda v: f"site:{_q(v)}",
    "filetype": lambda v: f"filetype:{v}",
    "ext": lambda v: f"ext:{v}",
    "intext": lambda v: f"intext:{_q(v)}",
    "inurl": lambda v: f"instreamset:(url):{_q(v)}",
    "intitle": lambda v: f"instreamset:(title):{_q(v)}",
}

_GITHUB_OPS = {
    "filename": lambda v: f"filename:{v}",
    "extension": lambda v: f"extension:{v}",
    "ext": lambda v: f"extension:{v}",
    "filetype": lambda v: f"extension:{v}",
    "path": lambda v: f"path:{v}",
    "repo": lambda v: f"repo:{v}",
    "user": lambda v: f"user:{v}",
    "org": lambda v: f"org:{v}",
    "language": lambda v: f"language:{v}",
}

_SHODAN_OPS = {
    "site": lambda v: f'ssl.cert.subject.cn:{_q(v)}',
    "hostname": lambda v: f"hostname:{v}",
    "port": lambda v: f"port:{v}",
    "product": lambda v: f"product:{_q(v)}",
    "org": lambda v: f"org:{_q(v)}",
    "country": lambda v: f"country:{v}",
    "net": lambda v: f"net:{v}",
    "intitle": lambda v: f'http.title:{_q(v)}',
    "html": lambda v: f'http.html:{_q(v)}',
}

_CENSYS_OPS = {
    "site": lambda v: f"dns.names:{v}",
    "port": lambda v: f"services.port:{v}",
    "intitle": lambda v: f'services.http.response.html_title:{_q(v)}',
    "html": lambda v: f'services.http.response.body:{_q(v)}',
    "product": lambda v: f'services.software.product:{_q(v)}',
}


class _StringSpec:
    """Per-dialect rendering rules for the string dialects."""

    def __init__(self, name, op_table, *, and_join=" ", or_kw="OR",
                 neg_prefix="-", neg_word=None):
        self.name = name
        self.op_table = op_table
        self.and_join = and_join
        self.or_kw = or_kw          # None => OR not supported by this target
        self.neg_prefix = neg_prefix
        self.neg_word = neg_word    # e.g. "not " for censys; else use neg_prefix


def _render_leaf(leaf: Node, spec: "_StringSpec") -> str:
    if isinstance(leaf, Op):
        renderer = spec.op_table.get(leaf.name)
        if renderer is None:
            raise Unsupported(f"Operator '{leaf.name}:' is not supported by {spec.name}.")
        return renderer(leaf.value)
    if isinstance(leaf, Phrase):
        return f'"{leaf.value}"'
    return _q(leaf.value)  # Term


def _render(node: Node, spec: "_StringSpec", top: bool = False) -> str:
    if isinstance(node, And):
        return spec.and_join.join(_render(c, spec) for c in node.children)
    if isinstance(node, Or):
        if spec.or_kw is None:
            raise Unsupported(f"OR grouping is not supported by {spec.name}.")
        inner = f" {spec.or_kw} ".join(_render(c, spec) for c in node.children)
        return inner if top else f"({inner})"
    if isinstance(node, Not):
        body = _render(node.child, spec)
        if spec.neg_word is not None:
            return f"{spec.neg_word}{body}"
        if isinstance(node.child, (And, Or)):
            body = f"({body})"
        return f"{spec.neg_prefix}{body}"
    return _render_leaf(node, spec)


def _emit_string(tree: Node, spec: "_StringSpec") -> str:
    return _render(tree, spec, top=True)


# --------------------------------------------------------------------------- #
# Elasticsearch Query DSL
# --------------------------------------------------------------------------- #
# Map neutral operator -> ES field used in a match clause.
_ES_FIELDS = {
    "site": "url.domain",
    "inurl": "url.full",
    "intitle": "title",
    "intext": "content",
    "filename": "file.name",
    "ext": "file.extension",
    "filetype": "file.extension",
    "extension": "file.extension",
    "path": "url.path",
    "host": "host.name",
    "hostname": "host.name",
}


def _es_clause(leaf: Node) -> dict:
    if isinstance(leaf, Op):
        field = _ES_FIELDS.get(leaf.name)
        if field is None:
            raise Unsupported(
                f"Operator '{leaf.name}:' has no Elasticsearch field mapping."
            )
        return {"match": {field: leaf.value}}
    if isinstance(leaf, Phrase):
        return {"match_phrase": {"content": leaf.value}}
    return {"match": {"content": leaf.value}}


def _es_node(node: Node) -> dict:
    """Recursively map an AST node to an Elasticsearch Query-DSL clause."""
    if isinstance(node, And):
        # Flatten direct negations into must_not for a clean, idiomatic bool.
        must: List[dict] = []
        must_not: List[dict] = []
        for c in node.children:
            if isinstance(c, Not):
                must_not.append(_es_node(c.child))
            else:
                must.append(_es_node(c))
        body: dict = {}
        if must:
            body["must"] = must
        if must_not:
            body["must_not"] = must_not
        return {"bool": body or {"must": []}}
    if isinstance(node, Or):
        return {"bool": {"should": [_es_node(c) for c in node.children],
                         "minimum_should_match": 1}}
    if isinstance(node, Not):
        return {"bool": {"must_not": [_es_node(node.child)]}}
    return _es_clause(node)


def _emit_elasticsearch(tree: Node) -> dict:
    return {"query": _es_node(tree)}


# Per-dialect string specs.
_SPECS = {
    "google": _StringSpec("google", _GOOGLE_OPS),
    "bing": _StringSpec("bing", _BING_OPS),
    "github": _StringSpec("github", _GITHUB_OPS),
    "shodan": _StringSpec("shodan", _SHODAN_OPS, or_kw=None),
    "censys": _StringSpec("censys", _CENSYS_OPS, and_join=" and ",
                          or_kw="or", neg_word="not "),
}


# --------------------------------------------------------------------------- #
# Public entry point
# --------------------------------------------------------------------------- #
def emit(tree: Node, dialect: str):
    """Compile ``tree`` to ``dialect``. Returns str, or dict for elasticsearch.

    Raises ``Unsupported`` or ``Truncation`` per the boundary rules.
    """
    if dialect not in DIALECTS:
        raise Unsupported(f"Unknown dialect: {dialect!r}")
    _check_budget(list(walk(tree)))

    if dialect == "elasticsearch":
        return _emit_elasticsearch(tree)
    spec = _SPECS.get(dialect)
    if spec is None:  # pragma: no cover
        raise Unsupported(f"Unhandled dialect: {dialect!r}")
    return _emit_string(tree, spec)
