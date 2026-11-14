"""Backend tests for the moby-dork TUI compiler (parser / hashing / dialects /
vault). Network-dependent ct_triage logic is tested only for its pure helpers.
"""
from __future__ import annotations

import json

import pytest

from moby_dork import ct_triage, vault
from moby_dork.ast import And, Not, Op, Or, Phrase, Term
from moby_dork.dialects import (
    BUDGET,
    DIALECTS,
    Truncation,
    Unsupported,
    emit,
    leaves,
    walk,
)
from moby_dork.hashing import canonical, hash_id
from moby_dork.lexer import LexError, tokenize
from moby_dork.parser import ParseError, parse

SAMPLE = 'site:example.edu "threat model" -filetype:pdf'


# --------------------------------------------------------------------------- #
# Lexer / parser
# --------------------------------------------------------------------------- #
def test_parse_shapes_leaves():
    tree = parse(SAMPLE)
    assert isinstance(tree, And)
    kinds = [type(c).__name__ for c in tree.children]
    assert kinds == ["Op", "Phrase", "Not"]
    assert tree.children[0] == Op("site", "example.edu")
    assert tree.children[1] == Phrase("threat model")
    assert tree.children[2] == Not(Op("filetype", "pdf"))


def test_negated_phrase_and_term():
    tree = parse('-"secret sauce" foo -bar')
    assert tree.children[0] == Not(Phrase("secret sauce"))
    assert tree.children[1] == Term("foo")
    assert tree.children[2] == Not(Term("bar"))


def test_operator_name_lowercased():
    # A single token collapses to a bare node (no And wrapper).
    assert parse("SITE:example.edu") == Op("site", "example.edu")


@pytest.mark.parametrize("bad", ['a:b "oops', "foo )", "bar ("])
def test_lexer_rejects_unbalanced(bad):
    with pytest.raises(LexError):
        tokenize(bad)


@pytest.mark.parametrize("empty", ["", "   ", "\t\n"])
def test_parse_empty_raises(empty):
    with pytest.raises(ParseError):
        parse(empty)


def test_empty_operator_value_raises():
    # "site:" with no value never tokenizes into a usable op.
    with pytest.raises((ParseError, LexError)):
        parse("site:")


# --------------------------------------------------------------------------- #
# Hashing / determinism
# --------------------------------------------------------------------------- #
def test_hash_is_order_independent():
    a = parse(SAMPLE)
    b = parse('-filetype:pdf "threat model" site:example.edu')
    assert hash_id(a) == hash_id(b)
    assert canonical(a) == canonical(b)


def test_hash_length_and_stability():
    h = hash_id(parse(SAMPLE))
    assert len(h) == 16
    assert h == hash_id(parse(SAMPLE))  # repeatable


def test_distinct_queries_distinct_hash():
    assert hash_id(parse("a b c")) != hash_id(parse("a b d"))


def test_canonical_is_valid_sorted_json():
    canon = canonical(parse(SAMPLE))
    doc = json.loads(canon)  # must parse
    assert doc["t"] == "and"


# --------------------------------------------------------------------------- #
# Traversal
# --------------------------------------------------------------------------- #
def test_leaves_and_walk_counts():
    tree = parse(SAMPLE)
    assert len(list(leaves(tree))) == 3
    negations = [neg for neg, _ in walk(tree)]
    assert negations == [False, False, True]


def test_double_negation_flips_back():
    tree = And((Not(Not(Term("x"))),))
    assert list(walk(tree)) == [(False, Term("x"))]


# --------------------------------------------------------------------------- #
# Dialects
# --------------------------------------------------------------------------- #
def test_google_bing_render_sample():
    tree = parse(SAMPLE)
    assert emit(tree, "google") == 'site:example.edu "threat model" -filetype:pdf'
    assert emit(tree, "bing") == 'site:example.edu "threat model" -filetype:pdf'


def test_github_site_unsupported():
    with pytest.raises(Unsupported):
        emit(parse(SAMPLE), "github")


def test_shodan_and_censys_filetype_unsupported():
    for d in ("shodan", "censys"):
        with pytest.raises(Unsupported):
            emit(parse(SAMPLE), d)


def test_github_maps_filetype_to_extension():
    assert emit(parse("filetype:py user:octocat"), "github") == "extension:py user:octocat"


def test_bing_inurl_intitle_rewrite():
    out = emit(parse("inurl:login intitle:admin"), "bing")
    assert out == "instreamset:(url):login instreamset:(title):admin"


def test_censys_joins_with_and():
    out = emit(parse("site:example.edu port:443"), "censys")
    assert out == "dns.names:example.edu and services.port:443"


def test_elasticsearch_dsl_structure():
    dsl = emit(parse(SAMPLE), "elasticsearch")
    bool_q = dsl["query"]["bool"]
    assert {"match": {"url.domain": "example.edu"}} in bool_q["must"]
    assert {"match_phrase": {"content": "threat model"}} in bool_q["must"]
    assert {"match": {"file.extension": "pdf"}} in bool_q["must_not"]


def test_truncation_over_budget():
    big = parse(" ".join(f"w{i}" for i in range(BUDGET + 1)))
    with pytest.raises(Truncation) as exc:
        emit(big, "google")
    assert exc.value.requested == BUDGET + 1
    assert exc.value.budget == BUDGET


def test_exactly_budget_ok():
    ok = parse(" ".join(f"w{i}" for i in range(BUDGET)))
    assert emit(ok, "google")  # no raise


def test_unknown_dialect_unsupported():
    with pytest.raises(Unsupported):
        emit(parse("foo"), "nope")


def test_every_dialect_handles_plain_terms():
    tree = parse("alpha beta")
    for d in DIALECTS:
        out = emit(tree, d)
        assert out  # str or non-empty dict


# --------------------------------------------------------------------------- #
# ct_triage pure helpers (no network)
# --------------------------------------------------------------------------- #
def test_categorize_noise_vs_prod():
    cat = ct_triage._categorize
    assert cat("dev.example.edu", "example.edu") == "noise"
    assert cat("vpn.example.edu", "example.edu") == "noise"
    assert cat("www.example.edu", "example.edu") == "prod"
    assert cat("portal.example.edu", "example.edu") == "prod"


def test_exclusion_list_prefers_resolving_noise_and_caps():
    recs = [
        ct_triage.Host("dev.x.edu", True, "noise"),
        ct_triage.Host("vpn.x.edu", True, "noise"),
        ct_triage.Host("www.x.edu", True, "prod"),
        ct_triage.Host("dead.x.edu", False, "noise"),
        ct_triage.Host("old.x.edu", True, "noise"),
        ct_triage.Host("mail.x.edu", True, "noise"),
        ct_triage.Host("stage.x.edu", True, "noise"),
    ]
    out = ct_triage.exclusion_list(recs, cap=5)
    assert len(out) == 5
    # resolving noise hosts come first; the dead host is deprioritized out.
    assert "dead.x.edu" not in out
    assert out[0] in {"dev.x.edu", "mail.x.edu", "old.x.edu", "stage.x.edu", "vpn.x.edu"}


def test_exclusion_list_never_excludes_prod():
    recs = [
        ct_triage.Host("dev.x.edu", True, "noise"),
        ct_triage.Host("www.x.edu", True, "prod"),
        ct_triage.Host("portal.x.edu", True, "prod"),
        ct_triage.Host("stage.x.edu", False, "noise"),
    ]
    assert ct_triage.exclusion_list(recs, cap=5) == ["dev.x.edu", "stage.x.edu"]


# --------------------------------------------------------------------------- #
# Vault
# --------------------------------------------------------------------------- #
def test_vault_save_recent_get_roundtrip(tmp_path):
    con = vault.connect(tmp_path / "v.db")
    tree = parse(SAMPLE)
    vault.save(
        con,
        hash_id=hash_id(tree),
        raw=SAMPLE,
        canonical=canonical(tree),
        dialect="google",
        emitted=emit(tree, "google"),
        diagnostics=[],
    )
    rows = vault.recent(con)
    assert len(rows) == 1
    row = vault.get(con, rows[0]["id"])
    assert row["dialect"] == "google"
    assert row["raw"] == SAMPLE


def test_vault_upsert_is_idempotent(tmp_path):
    con = vault.connect(tmp_path / "v.db")
    tree = parse(SAMPLE)
    kw = dict(hash_id=hash_id(tree), raw=SAMPLE, canonical=canonical(tree),
              dialect="google", emitted="x", diagnostics=[])
    vault.save(con, **kw)
    vault.save(con, **{**kw, "emitted": "y"})
    rows = vault.recent(con)
    assert len(rows) == 1  # same (hash_id, dialect) updated, not duplicated
    assert rows[0]["emitted"] == "y"


def test_vault_filter(tmp_path):
    con = vault.connect(tmp_path / "v.db")
    t = parse(SAMPLE)
    vault.save(con, hash_id=hash_id(t), raw=SAMPLE, canonical=canonical(t),
               dialect="google", emitted="g", diagnostics=[])
    vault.save(con, hash_id=hash_id(t), raw=SAMPLE, canonical=canonical(t),
               dialect="bing", emitted="b", diagnostics=[])
    assert len(vault.recent(con, query_filter="bing")) == 1
    assert len(vault.recent(con, query_filter="zzz")) == 0


def test_vault_export_ndjson(tmp_path):
    con = vault.connect(tmp_path / "v.db")
    tree = parse(SAMPLE)
    vault.save(con, hash_id=hash_id(tree), raw=SAMPLE, canonical=canonical(tree),
               dialect="elasticsearch", emitted=emit(tree, "elasticsearch"),
               diagnostics=["note"])
    out = tmp_path / "export.ndjson"
    count = vault.export_ndjson(con, out)
    assert count == 1
    rec = json.loads(out.read_text().splitlines()[0])
    assert rec["dialect"] == "elasticsearch"
    assert isinstance(rec["emitted"], dict)  # re-hydrated from JSON column
    assert rec["diagnostics"] == ["note"]


# --------------------------------------------------------------------------- #
# OR node + grouping (extension)
# --------------------------------------------------------------------------- #
def test_or_precedence_below_and():
    # a b OR c  ==  (a AND b) OR c
    tree = parse("a b OR c")
    assert isinstance(tree, Or)
    assert isinstance(tree.children[0], And)
    assert tree.children[1] == Term("c")


def test_pipe_is_or():
    assert parse("a | b") == Or((Term("a"), Term("b")))


def test_grouping_overrides_precedence():
    tree = parse("a (b OR c)")
    assert isinstance(tree, And)
    assert tree.children[0] == Term("a")
    assert isinstance(tree.children[1], Or)


def test_negated_group():
    tree = parse("-(a OR b)")
    assert isinstance(tree, Not)
    assert isinstance(tree.child, Or)


def test_or_hash_order_independent():
    assert hash_id(parse("a OR b")) == hash_id(parse("b OR a"))


def test_google_renders_or_group():
    assert emit(parse("site:x.io (a OR b)"), "google") == "site:x.io (a OR b)"


def test_top_level_or_not_double_wrapped():
    assert emit(parse("a OR b"), "google") == "a OR b"


def test_censys_or_and_negation_words():
    out = emit(parse("port:443 (a OR b)"), "censys")
    assert out == "services.port:443 and (a or b)"


def test_shodan_rejects_or():
    with pytest.raises(Unsupported):
        emit(parse("a OR b"), "shodan")


def test_elasticsearch_should_clause():
    dsl = emit(parse("a OR b"), "elasticsearch")
    should = dsl["query"]["bool"]["should"]
    assert {"match": {"content": "a"}} in should
    assert dsl["query"]["bool"]["minimum_should_match"] == 1


def test_leaves_count_across_or():
    assert len(list(leaves(parse("a (b OR c) -d")))) == 4


def test_missing_close_paren_errors():
    with pytest.raises((ParseError, LexError)):
        parse("a (b OR c")
