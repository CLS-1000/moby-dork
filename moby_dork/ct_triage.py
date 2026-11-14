"""Passive Certificate Transparency triage.

Pulls subdomains for an apex from crt.sh (passive, read-only), normalizes the
labels, optionally performs a local DNS pre-flight (``socket.getaddrinfo``),
scores each host as ``noise`` or ``prod`` with a prefix heuristic, and produces
a capped ``-site:`` exclusion list.

Network and DNS are best-effort: failures degrade to empty/False rather than
raising, so the UI stays responsive.
"""
from __future__ import annotations

import json
import re
import socket
import urllib.request
from dataclasses import dataclass
from typing import List

__all__ = ["Host", "fetch_crtsh", "triage", "exclusion_list", "MAX_EXCLUDE"]

MAX_EXCLUDE = 5

_CRTSH_URL = "https://crt.sh/?q=%25.{apex}&output=json&exclude=expired"

# Prefixes that typically indicate non-production / low-value hosts.
_NOISE_TOKENS = (
    "dev", "test", "stage", "staging", "qa", "uat", "sandbox", "demo",
    "internal", "intranet", "vpn", "mail", "smtp", "webmail", "autodiscover",
    "ci", "jenkins", "gitlab", "git", "jira", "confluence", "admin",
    "old", "legacy", "tmp", "temp", "beta", "preview",
)


@dataclass(frozen=True)
class Host:
    host: str
    resolves: bool
    category: str  # "noise" | "prod"


def _normalize(name: str, apex: str) -> str | None:
    sub = name.strip().lower().rstrip(".")
    if sub.startswith("*."):
        sub = sub[2:]
    if not sub:
        return None
    if sub == apex or sub.endswith("." + apex):
        return sub
    return None


def fetch_crtsh(apex: str, timeout: int = 25) -> List[str]:
    """Return a sorted, de-duplicated list of hostnames seen in CT logs."""
    apex = re.sub(r"^https?://", "", apex.strip()).strip("/").lower()
    if not apex:
        return []
    url = _CRTSH_URL.format(apex=apex)
    req = urllib.request.Request(url, headers={"User-Agent": "moby-dork-ct/1.0"})
    found: set[str] = set()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310
            if getattr(resp, "status", 200) != 200:
                return []
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
    except Exception:
        return []
    for entry in data:
        for raw_name in str(entry.get("name_value", "")).split("\n"):
            norm = _normalize(raw_name, apex)
            if norm:
                found.add(norm)
        norm_cn = _normalize(str(entry.get("common_name", "")), apex)
        if norm_cn:
            found.add(norm_cn)
    return sorted(found)


def _resolves(host: str, timeout: float = 2.0) -> bool:
    prev = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        socket.getaddrinfo(host, None)
        return True
    except Exception:
        return False
    finally:
        socket.setdefaulttimeout(prev)


def _categorize(host: str, apex: str) -> str:
    label_blob = host[: -len(apex)].rstrip(".") if host.endswith(apex) else host
    labels = re.split(r"[.\-_]", label_blob)
    for lab in labels:
        if lab in _NOISE_TOKENS:
            return "noise"
    return "prod"


def triage(apex: str, do_dns: bool = True, cap: int | None = None) -> List[Host]:
    """Fetch, (optionally) resolve, and categorize hosts for ``apex``.

    ``cap`` limits how many hosts are returned (noise first), mainly to keep the
    DNS pre-flight bounded; pass ``None`` for all.
    """
    apex = re.sub(r"^https?://", "", apex.strip()).strip("/").lower()
    names = fetch_crtsh(apex)

    # Rank noise-looking hosts first so a cap keeps the useful exclusions.
    ranked = sorted(
        names, key=lambda h: (0 if _categorize(h, apex) == "noise" else 1, h)
    )
    if cap is not None:
        ranked = ranked[: max(cap * 4, cap)]  # headroom before DNS filtering

    records: List[Host] = []
    for host in ranked:
        resolves = _resolves(host) if do_dns else True
        records.append(Host(host=host, resolves=resolves, category=_categorize(host, apex)))
    return records


def exclusion_list(records: List[Host], cap: int = MAX_EXCLUDE) -> List[str]:
    """Pick up to ``cap`` noise hosts to exclude: resolving ones first.

    Prod hosts are never excluded — padding the list with them (e.g.
    ``-site:www.<apex>``) would hide the very site being searched.
    """
    noise = [r for r in records if r.category == "noise"]
    ordered = sorted(noise, key=lambda r: (0 if r.resolves else 1, r.host))
    return [r.host for r in ordered[:cap]]
