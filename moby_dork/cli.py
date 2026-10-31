import socket
#!/usr/bin/env python3
"""
dork_builder.py - Reconnaissance Query Compiler, Validator & Training Engine.
Engine Features:
  - Lexical Tokenizer & AST Validation (Unclosed quotes, parenthetical balance, token budget)
  - Multi-Engine Dialect Compilation (Google, Bing/DDG, GitHub Search)
  - Deterministic Normalization & Deduplicated Hashing
  - UNIX Pipeline Support (stdin ingestion, silent headless mode, NDJSON streaming)
  - Dual-Write Persistence Engine (Append-only JSONL + SQLite Vault)
"""

import sys
import os
import re
import json
import sqlite3
import hashlib
import argparse
import urllib.parse
import urllib.request
from pathlib import Path
from datetime import datetime, timezone
from dataclasses import dataclass, field, asdict
from typing import List, Dict, Optional, Tuple

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "dork_vault.db"
JSONL_PATH = BASE_DIR / "dork_vault.jsonl"


# =====================================================================
# Parser, Tokenizer & Lexer
# =====================================================================


def validate_domain_dns(domain: str) -> Tuple[bool, str]:
    """Verifies host resolution via socket.gethostbyname before launching recon passes."""
    clean_host = re.sub(r"^https?://", "", domain).split("/")[0].strip()
    try:
        ip = socket.gethostbyname(clean_host)
        return True, ip
    except socket.gaierror as err:
        return False, f"DNS resolution failed: {err}"
    except Exception as err:
        return False, str(err)

class DorkLexer:
    """Tokenizes and audits query strings against engine syntax constraints."""

    @staticmethod
    def audit(query_str: str) -> Tuple[List[str], List[str]]:
        errors = []
        warnings = []

        if not query_str.strip():
            return (["Empty query string."], [])

        # 1. Unclosed Quotes Check
        quote_count = query_str.count('"')
        if quote_count % 2 != 0:
            errors.append(f"Syntax Error: Unclosed double-quote detected ({quote_count} quotes).")

        # 2. Parentheses Balance Check
        depth = 0
        for char in query_str:
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
            if depth < 0:
                errors.append("Syntax Error: Unbalanced closing parenthesis ')' without opening '('.")
                break
        if depth > 0:
            errors.append(f"Syntax Error: Unbalanced opening parenthesis '(' ({depth} unclosed).")

        # 3. Colon Spacing Auditing
        bad_colons = re.findall(r"\b(site|filetype|ext|inurl|intitle|intext|path|filename):\s+", query_str)
        if bad_colons:
            errors.append(f"Syntax Error: Invalid space after colon in '{bad_colons[0]}:'.")

        # 4. Token & Operator Budget Limits
        tokens = query_str.split()
        if len(tokens) > 32:
            warnings.append(f"Token Budget Warning: Query contains {len(tokens)} terms (Search engines truncate >32 tokens).")

        operators = re.findall(r"\b(site|filetype|ext|inurl|intitle|intext|allinurl|allintitle):", query_str)
        if len(operators) > 5:
            warnings.append(f"Complexity Warning: Query chains {len(operators)} structural operators; filters may degrade.")

        if " or " in query_str:
            warnings.append("Case Warning: Lowercase 'or' detected. Boolean operations require uppercase 'OR' or '|'.")

        return (errors, warnings)

    @staticmethod
    def canonicalize(query_str: str) -> str:
        """Produces a deterministic, whitespace-normalized, sorted token representation."""
        clean = re.sub(r"\s+", " ", query_str.strip())
        # Extract quoted segments safely
        tokens = re.findall(r"\(.*?\)|(?:\b[\w-]+:)?\"[^\"]*\"|\S+", clean)
        # Standardize operator casing to lowercase keys
        normalized_tokens = []
        for t in tokens:
            if ":" in t and not t.startswith('"') and not t.startswith("("):
                op, val = t.split(":", 1)
                normalized_tokens.append(f"{op.lower()}:{val}")
            else:
                normalized_tokens.append(t)
        normalized_tokens.sort()
        return " ".join(normalized_tokens)


# =====================================================================
# Dialect Translation Engine
# =====================================================================


# =====================================================================
# Passive Recon: Certificate Transparency (crt.sh)
# =====================================================================

class CTHarvester:
    """Queries public Certificate Transparency logs via crt.sh JSON endpoint."""

    CRTSH_URL = "https://crt.sh/?q=%.{domain}&output=json&exclude=expired"
    CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names"

    @classmethod
    def _fetch_certspotter(cls, domain: str, timeout: int = 15) -> List[str]:
        req = urllib.request.Request(
            cls.CERTSPOTTER_URL.format(domain=domain),
            headers={"User-Agent": "Mozilla/5.0"}
        )
        found = set()
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status == 200:
                    entries = json.loads(resp.read().decode("utf-8", errors="ignore"))
                    for entry in entries:
                        for name in entry.get("dns_names", []):
                            sub = name.strip().lower()
                            if sub.startswith("*."):
                                sub = sub[2:]
                            if sub and (sub == domain or sub.endswith("." + domain)):
                                found.add(sub)
        except Exception:
            pass
        return list(found)

    @classmethod
    def harvest(cls, domain: str, timeout: int = 25, retries: int = 2) -> List[str]:
        clean_dom = re.sub(r"^https?://", "", domain).strip("/")
        if not clean_dom:
            return []

        # Check SQLite cache first
        try:
            with sqlite3.connect(DB_PATH) as conn:
                cur = conn.cursor()
                cur.execute("SELECT subdomains_json FROM subdomain_cache WHERE target_domain = ?", (clean_dom,))
                cached_row = cur.fetchone()
                if cached_row:
                    return json.loads(cached_row[0])
        except Exception:
            pass

        url = cls.CRTSH_URL.format(domain=clean_dom)
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
        )

        discovered = set()
        data = None
        for attempt in range(1, retries + 1):
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    if resp.status == 200:
                        raw = resp.read().decode("utf-8", errors="ignore")
                        data = json.loads(raw)
                        break
            except Exception as err:
                if attempt == retries:
                    sys.stderr.write(f"[!] crt.sh unavailable ({err}). Attempting fallback source...\n")
                    # Fallback to CertSpotter
                    fb_subs = cls._fetch_certspotter(clean_dom)
                    if fb_subs:
                        discovered.update(fb_subs)
                    else:
                        sys.stderr.write("[!] All CT log providers timed out or failed.\n")
                        return []
                else:
                    import time
                    time.sleep(1)

        if data:
            for entry in data:
                name_value = entry.get("name_value", "")
                for raw_name in name_value.split("\n"):
                    sub = raw_name.strip().lower()
                    if sub.startswith("*."):
                        sub = sub[2:]
                    if sub and (sub == clean_dom or sub.endswith("." + clean_dom)):
                        discovered.add(sub)

        results = sorted(discovered)
        if results:
            try:
                with sqlite3.connect(DB_PATH) as conn:
                    conn.execute("""
                        INSERT OR REPLACE INTO subdomain_cache 
                        (target_domain, cached_at, subdomain_count, subdomains_json)
                        VALUES (?, ?, ?, ?);
                    """, (
                        clean_dom,
                        datetime.now(timezone.utc).isoformat(),
                        len(results),
                        json.dumps(results)
                    ))
                    conn.commit()
            except Exception:
                pass
        return results

class DialectCompiler:
    """Translates generic recon logic into engine-specific search syntax."""

    @staticmethod
    def to_google(domain: str, category: str, keywords: List[str], filetypes: List[str], exclusions: Optional[List[str]] = None) -> str:
        parts = []
        if domain:
            parts.append(f"site:{domain}")
        if filetypes:
            if len(filetypes) == 1:
                parts.append(f"filetype:{filetypes[0]}")
            else:
                parts.append("(" + " OR ".join([f"filetype:{ft}" for ft in filetypes]) + ")")
        if category == "open_dir":
            parts.append('intitle:"index of /"')
        elif category == "admin":
            parts.append('inurl:login intitle:admin')

        # Append content keywords if not already covered by category anchors
        for kw in keywords:
            if category == "admin" and kw.lower() == "admin":
                continue
            parts.append(f'"{kw}"' if " " in kw else kw)
        if exclusions:
            for ex in exclusions:
                parts.append(f"-site:{ex}")
        return " ".join(parts)

    @staticmethod
    def to_bing(domain: str, category: str, keywords: List[str], filetypes: List[str], exclusions: Optional[List[str]] = None) -> str:
        parts = []
        if domain:
            parts.append(f"site:{domain}")
        if filetypes:
            parts.append(" OR ".join([f"filetype:{ft}" for ft in filetypes]))
        if category == "open_dir":
            parts.append('intitle:"index of"')
        elif category == "admin":
            parts.append('instreamset:(url):login instreamset:(title):admin')

        for kw in keywords:
            if category == "admin" and kw.lower() == "admin":
                continue
            parts.append(f'"{kw}"' if " " in kw else kw)
        if exclusions:
            for ex in exclusions:
                parts.append(f"-site:{ex}")
        return " ".join(parts)

    @staticmethod
    def to_github(domain: str, category: str, keywords: List[str], filetypes: List[str]) -> str:
        parts = []
        clean_org = domain.split(".")[0] if domain else ""
        if clean_org:
            parts.append(f'"{clean_org}"')
        if filetypes:
            for ft in filetypes:
                parts.append(f"extension:{ft}")
        if category == "env_secrets":
            parts.append('filename:.env "DB_PASSWORD"')
        elif category == "db_dumps":
            parts.append('filename:dump.sql "INSERT INTO"')
        elif category == "admin":
            parts.append('path:admin')
        else:
            for kw in keywords:
                parts.append(kw)
        return " ".join(parts)

    @staticmethod
    def to_shodan(domain: str, category: str, keywords: List[str], filetypes: List[str]) -> str:
        parts = []
        if domain:
            parts.append(f'ssl.cert.subject.cn:"{domain}"')
        if category == "open_dir":
            parts.append('http.title:"index of /"')
        elif category == "db_dumps":
            parts.append('http.html:"INSERT INTO"')
        elif category == "env_secrets":
            parts.append('http.html:"DB_PASSWORD"')
        elif category == "admin":
            parts.append('http.title:"admin" http.html:"login"')
        for kw in keywords:
            if category == "admin" and kw.lower() == "admin":
                continue
            if kw not in ["INSERT INTO", "DB_PASSWORD"]:
                parts.append(f'"{kw}"' if " " in kw else kw)
        return " ".join(parts)

    @staticmethod
    def to_censys(domain: str, category: str, keywords: List[str], filetypes: List[str]) -> str:
        parts = []
        if domain:
            parts.append(f'dns.names: {domain}')
        if category == "open_dir":
            parts.append('services.http.response.html_title: "Index of /"')
        elif category == "db_dumps":
            parts.append('services.http.response.body: "INSERT INTO"')
        elif category == "env_secrets":
            parts.append('services.http.response.body: "DB_PASSWORD"')
        elif category == "admin":
            parts.append('services.http.response.html_title: "admin" AND services.http.response.body: "login"')
        for kw in keywords:
            if category == "admin" and kw.lower() == "admin":
                continue
            if kw not in ["INSERT INTO", "DB_PASSWORD"]:
                parts.append(f'"{kw}"' if " " in kw else kw)
        return " AND ".join(parts) if len(parts) > 1 and " AND " not in parts[0] else " ".join(parts)


# =====================================================================
# Persistence Engine (SQLite + JSONL Dual-Write)
# =====================================================================

@dataclass
class DorkRecord:
    hash_id: str
    timestamp_utc: str
    target_domain: str
    category: str
    canonical_query: str
    dialects: Dict[str, str]

    @classmethod
    def create(cls, domain: str, category: str, canonical_q: str, dialects: Dict[str, str]) -> "DorkRecord":
        ts = datetime.now(timezone.utc).isoformat()
        # Hash against canonical representation for deduplication
        hash_id = hashlib.sha256(canonical_q.encode("utf-8")).hexdigest()[:16]
        return cls(
            hash_id=hash_id,
            timestamp_utc=ts,
            target_domain=domain or "global",
            category=category,
            canonical_query=canonical_q,
            dialects=dialects
        )


    @classmethod
    def record_query(cls, record) -> None:
        """Alias for persist_record to handle static/class calls with dict or DorkRecord."""
        rec = record.to_dict() if hasattr(record, "to_dict") else (record if isinstance(record, dict) else vars(record))
        cls().persist_record(rec)

    def persist_record(self, record: dict) -> None:
        """Atomically persist record to SQLite dork_records and append to NDJSON stream."""
        jsonl_line = json.dumps(record, separators=(',', ':')) + chr(10)

        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT OR IGNORE INTO dork_records
                (hash_id, timestamp_utc, target_domain, category, canonical_query, dialects_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    record['hash_id'],
                    record['timestamp_utc'],
                    record['target_domain'],
                    record['category'],
                    record['canonical_query'],
                    json.dumps(record['dialects']),
                ),
            )
            if cursor.rowcount > 0:
                with open(self.jsonl_path, 'a', encoding='utf-8') as f:
                    f.write(jsonl_line)

    @staticmethod
    def init_db():
        with sqlite3.connect(DB_PATH) as conn:
            # Check existing columns if table already exists
            cur = conn.cursor()
            cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='dork_records';")
            table_exists = cur.fetchone() is not None

            if table_exists:
                cur.execute("PRAGMA table_info(dork_records);")
                columns = [row[1] for row in cur.fetchall()]
                # If old schema detected, migrate columns
                if "canonical_query" not in columns:
                    conn.execute("ALTER TABLE dork_records ADD COLUMN canonical_query TEXT DEFAULT '';")
                if "dialects_json" not in columns:
                    conn.execute("ALTER TABLE dork_records ADD COLUMN dialects_json TEXT DEFAULT '{}';")
            else:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS dork_records (
                        hash_id TEXT PRIMARY KEY,
                        timestamp_utc TEXT NOT NULL,
                        target_domain TEXT NOT NULL,
                        category TEXT NOT NULL,
                        canonical_query TEXT NOT NULL,
                        dialects_json TEXT NOT NULL
                    );
                """)

            conn.execute("CREATE INDEX IF NOT EXISTS idx_dom ON dork_records(target_domain);")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS subdomain_cache (
                    target_domain TEXT PRIMARY KEY,
                    cached_at TEXT NOT NULL,
                    subdomain_count INTEGER NOT NULL,
                    subdomains_json TEXT NOT NULL
                );
            """)
            conn.commit()

    @classmethod
    def record_query(cls, record: DorkRecord) -> None:
        cls.init_db()
        # 1. Append JSONL
        with open(JSONL_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(asdict(record)) + "\n")

        # 2. SQLite Upsert
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute("""
                INSERT OR REPLACE INTO dork_records 
                (hash_id, timestamp_utc, target_domain, category, canonical_query, dialects_json)
                VALUES (?, ?, ?, ?, ?, ?);
            """, (
                record.hash_id,
                record.timestamp_utc,
                record.target_domain,
                record.category,
                record.canonical_query,
                json.dumps(record.dialects)
            ))
            conn.commit()

    @staticmethod
    def query_history(target: Optional[str] = None, limit: int = 15) -> List[Tuple]:
        StorageManager.init_db()
        with sqlite3.connect(DB_PATH) as conn:
            cur = conn.cursor()
            if target:
                cur.execute("""
                    SELECT timestamp_utc, target_domain, category, canonical_query 
                    FROM dork_records WHERE target_domain = ? 
                    ORDER BY timestamp_utc DESC LIMIT ?;
                """, (target, limit))
            else:
                cur.execute("""
                    SELECT timestamp_utc, target_domain, category, canonical_query 
                    FROM dork_records
                    ORDER BY timestamp_utc DESC LIMIT ?;
                """, (limit,))
            return cur.fetchall()


class StorageManager:
    @classmethod
    def query_history(cls, target: str = None, limit: int = 50) -> list:
        instance = cls()
        with sqlite3.connect(instance.db_path) as conn:
            cur = conn.cursor()
            if target:
                cur.execute(
                    '''SELECT timestamp_utc, target_domain, category, canonical_query 
                       FROM dork_records WHERE target_domain = ? 
                       ORDER BY timestamp_utc DESC LIMIT ?''',
                    (target, limit)
                )
            else:
                cur.execute(
                    '''SELECT timestamp_utc, target_domain, category, canonical_query 
                       FROM dork_records 
                       ORDER BY timestamp_utc DESC LIMIT ?''',
                    (limit,)
                )
            return cur.fetchall()

    @classmethod
    def record_query(cls, record) -> None:
        rec = record.to_dict() if hasattr(record, 'to_dict') else (record if isinstance(record, dict) else vars(record))
        cls().persist_record(rec)

    """Manages SQLite storage (dork_vault.db) and append-only NDJSON streaming (dork_vault.jsonl)."""

    def __init__(self, db_path: str = None, jsonl_path: str = None):
        self.db_path = db_path or DB_PATH
        self.jsonl_path = jsonl_path or JSONL_PATH
        self.init_db()

    def persist_record(self, record: dict) -> None:
        """Atomically persist record to SQLite dork_records and append to NDJSON stream."""
        jsonl_line = json.dumps(record, separators=(',', ':')) + chr(10)

        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT OR IGNORE INTO dork_records 
                (hash_id, timestamp_utc, target_domain, category, canonical_query, dialects_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    record['hash_id'],
                    record['timestamp_utc'],
                    record['target_domain'],
                    record['category'],
                    record['canonical_query'],
                    json.dumps(record['dialects']),
                ),
            )
            if cursor.rowcount > 0:
                with open(self.jsonl_path, 'a', encoding='utf-8') as f:
                    f.write(jsonl_line)

    @staticmethod
    def init_db():
        with sqlite3.connect(DB_PATH) as conn:
            cur = conn.cursor()
            cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='dork_records';")
            table_exists = cur.fetchone() is not None

            if table_exists:
                cur.execute("PRAGMA table_info(dork_records);")
                columns = [row[1] for row in cur.fetchall()]
                if "canonical_query" not in columns:
                    conn.execute("ALTER TABLE dork_records ADD COLUMN canonical_query TEXT DEFAULT '';")
                if "dialects_json" not in columns:
                    conn.execute("ALTER TABLE dork_records ADD COLUMN dialects_json TEXT DEFAULT '{}';")
            else:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS dork_records (
                        hash_id TEXT PRIMARY KEY,
                        timestamp_utc TEXT,
                        target_domain TEXT,
                        category TEXT,
                        canonical_query TEXT,
                        dialects_json TEXT
                    );
                    """
                )
                conn.execute("CREATE INDEX IF NOT EXISTS idx_dom ON dork_records(target_domain);")

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS subdomain_cache (
                    target_domain TEXT PRIMARY KEY,
                    cached_at TEXT,
                    subdomain_count INTEGER,
                    subdomains_json TEXT
                );
                """
            )
            conn.commit()

    @classmethod
    def get_cached_subdomains(cls, domain: str) -> list:
        instance = cls()
        with sqlite3.connect(instance.db_path) as conn:
            cur = conn.cursor()
            cur.execute("SELECT subdomains_json FROM subdomain_cache WHERE target_domain = ?", (domain,))
            row = cur.fetchone()
            if row:
                return json.loads(row[0])
        return []

    @classmethod
    def save_cached_subdomains(cls, domain: str, subdomains: list) -> None:
        instance = cls()
        with sqlite3.connect(instance.db_path) as conn:
            cur = conn.cursor()
            now = datetime.now(timezone.utc).isoformat()
            cur.execute(
                """
                INSERT OR REPLACE INTO subdomain_cache (target_domain, cached_at, subdomain_count, subdomains_json)
                VALUES (?, ?, ?, ?)
                """,
                (domain, now, len(subdomains), json.dumps(subdomains))
            )
            conn.commit()


def build_target_matrix(domain: str, exclusions: Optional[List[str]] = None) -> List[DorkRecord]:
    clean_dom = re.sub(r"^https?://", "", domain).strip("/")
    vectors = [
        ("open_dir", ["backup"], []),
        ("db_dumps", ["INSERT INTO"], ["sql", "dump"]),
        ("env_secrets", ["DB_PASSWORD"], ["env", "ini"]),
        ("admin", ["admin"], [])
    ]
    records = []
    for cat, kws, fts in vectors:
        google_q = DialectCompiler.to_google(clean_dom, cat, kws, fts, exclusions=exclusions)
        bing_q = DialectCompiler.to_bing(clean_dom, cat, kws, fts, exclusions=exclusions)
        gh_q = DialectCompiler.to_github(clean_dom, cat, kws, fts)
        shodan_q = DialectCompiler.to_shodan(clean_dom, cat, kws, fts)
        censys_q = DialectCompiler.to_censys(clean_dom, cat, kws, fts)
        canonical = DorkLexer.canonicalize(google_q)
        dialects = {
            "google": google_q,
            "bing": bing_q,
            "github": gh_q,
            "shodan": shodan_q,
            "censys": censys_q
        }
        hash_id = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
        rec = DorkRecord(
            hash_id=hash_id,
            timestamp_utc=datetime.now(timezone.utc).isoformat(),
            target_domain=clean_dom,
            category=cat,
            canonical_query=canonical,
            dialects=dialects
        )
        records.append(rec)
    return records

def parse_cli_args():
    parser = argparse.ArgumentParser(
        description="moby-dork: Reconnaissance Query Compiler & Engine Validator"
    )
    parser.add_argument("--target", "-t", type=str, help="Target domain for recon execution")
    parser.add_argument("--matrix", "-m", action="store_true", help="Compile complete multi-vector audit matrix")
    parser.add_argument("--crtsh", action="store_true", help="Passively harvest subdomains from crt.sh CT logs")
    parser.add_argument("--exclude-subs", action="store_true", help="Append -site: exclusions for cached subdomains (capped to 5)")
    parser.add_argument("--lint", "-l", type=str, help="Lint raw query for lexer errors, quote closure, and budget")
    parser.add_argument("--json", action="store_true", help="Stream machine-readable NDJSON to stdout")
    parser.add_argument("--no-save", action="store_true", help="Disable persistence writing to SQLite/JSONL")
    parser.add_argument("--history", action="store_true", help="View recent vault query records")
    return parser.parse_args()


def main():
    args = parse_cli_args()
    StorageManager.init_db()

    # 1. Standard Input Pipeline Mode (e.g. cat domains.txt | dork-builder --matrix --json)
    if not sys.stdin.isatty():
        targets = [line.strip() for line in sys.stdin if line.strip()]
        for t in targets:
            recs = build_target_matrix(t)
            for r in recs:
                if not args.no_save:
                    StorageManager.record_query(r)
                if args.json:
                    sys.stdout.write(json.dumps(asdict(r)) + "\n")
                else:
                    sys.stdout.write(f"[{r.target_domain}] {r.category} -> {r.dialects['google']}\n")
        sys.exit(0)

    # 2. Raw Query Linter
    # Passive Subdomain Enumeration via CT Logs
    if args.target and args.crtsh and not args.matrix:
        subs = CTHarvester.harvest(args.target)
        if args.json:
            sys.stdout.write(json.dumps({
                "target_domain": args.target,
                "count": len(subs),
                "subdomains": subs
            }) + "\n")
        else:
            print(f"\n[+] Harvested {len(subs)} subdomains for {args.target} via crt.sh:\n")
            for s in subs:
                print(f"  • {s}")
        sys.exit(0)

    if args.lint:
        errors, warnings = DorkLexer.audit(args.lint)
        canonical = DorkLexer.canonicalize(args.lint)
        if args.json:
            sys.stdout.write(json.dumps({
                "raw_query": args.lint,
                "canonical_query": canonical,
                "errors": errors,
                "warnings": warnings,
                "is_valid": len(errors) == 0
            }) + "\n")
        else:
            print("\n--- QUERY AUDIT REPORT ---")
            print(f"Raw:       {args.lint}")
            print(f"Canonical: {canonical}")
            if errors:
                print("\n[!] Errors:")
                for e in errors:
                    print(f"    • {e}")
            if warnings:
                print("\n[*] Warnings:")
                for w in warnings:
                    print(f"    • {w}")
            if not errors and not warnings:
                print("\n[✓] Query structure, quotes, and token budget valid.")
        sys.exit(1 if errors else 0)

    # 3. Headless Target Matrix Execution
    if args.target and args.matrix:
        exclusions = []
        if getattr(args, "exclude_subs", False):
            cached = StorageManager.get_cached_subdomains(args.target)
            noise_matches = [s for s in cached if any(k in s for k in ("stage", "dev", "test", "admin", "mail"))]
            exclusions = noise_matches[:5] if noise_matches else cached[:5]
        recs = build_target_matrix(args.target, exclusions=exclusions if getattr(args, "exclude_subs", False) else None)
        for r in recs:
            if not args.no_save:
                StorageManager.record_query(r)
            if args.json:
                sys.stdout.write(json.dumps(asdict(r)) + "\n")
            else:
                print(f"\n[{r.category.upper()}] (Hash: {r.hash_id})")
                print(f"  Google: {r.dialects['google']}")
                print(f"  Bing:   {r.dialects['bing']}")
                print(f"  GitHub: {r.dialects['github']}")
                print(f"  Shodan: {r.dialects['shodan']}")
                print(f"  Censys: {r.dialects['censys']}")
        sys.exit(0)

    # 4. Vault History Output
    if args.history:
        rows = StorageManager.query_history(target=args.target)
        if args.json:
            for ts, dom, cat, q in rows:
                sys.stdout.write(json.dumps({"timestamp": ts, "target": dom, "category": cat, "query": q}) + "\n")
        else:
            print(f"\n--- DORK VAULT HISTORY ({len(rows)} records) ---")
            for ts, dom, cat, q in rows:
                print(f"[{ts[:19]}] {dom:20} [{cat:12}] {q}")
        sys.exit(0)

    # 5. Interactive Fallback Menu
    print("Dork Craft Engine: Run with --help to see automated CLI & pipeline flags.")
    print("Launching interactive mode...")
    domain = input("Enter target domain: ").strip()
    if domain:
        recs = build_target_matrix(domain)
        for r in recs:
            StorageManager.record_query(r)
            print(f"\n[{r.category.upper()}]")
            print(f"  Google: {r.dialects['google']}")
            print(f"  Bing:   {r.dialects['bing']}")
            print(f"  GitHub: {r.dialects['github']}")


if __name__ == "__main__":
    main()
