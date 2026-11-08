"""Deterministic canonicalization and hashing of the neutral AST.

``canonical`` serializes the AST to a stable, sorted JSON string. ``hash_id``
takes the 16-char SHA-256 prefix of that canonical form. Two queries that are
logically identical (same leaves, any order) produce the same hash.
"""
from __future__ import annotations

import hashlib
import json

from .ast import Node

__all__ = ["canonical", "hash_id", "HASH_LEN"]

HASH_LEN = 16


def canonical(tree: Node) -> str:
    """Stable, sorted JSON representation of the AST."""
    return json.dumps(tree.to_canon(), sort_keys=True, separators=(",", ":"))


def hash_id(tree: Node) -> str:
    """16-character SHA-256 prefix of the canonical form."""
    digest = hashlib.sha256(canonical(tree).encode("utf-8")).hexdigest()
    return digest[:HASH_LEN]
