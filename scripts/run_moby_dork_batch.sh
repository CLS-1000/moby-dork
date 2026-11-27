#!/usr/bin/env bash
# Run moby-dork over a list of domains and write the harvest manifest that
# notitia-civica's spec1_bridge/moby_runner.py registers.
#
# Usage:
#   run_moby_dork_batch.sh [targets.txt] [output_dir]
#
# Output (all inside output_dir, which is the base dir for moby_runner):
#   blobs/<domain>_<UTC timestamp>.json    raw `moby-dork crtsh <domain> --json` output
#   harvest_manifest.jsonl                 one line per captured domain:
#     {"domain", "retrieved_at_utc", "analysis_tier", "sha256", "file"}
#   logs/<domain>_<UTC timestamp>.log      moby-dork's stderr, kept on failure too
#
# Then, from the newsroom checkout:
#   python -m spec1_bridge.moby_runner <output_dir>/harvest_manifest.jsonl --dsn postgresql://...

set -uo pipefail

TARGET_FILE="${1:-targets.txt}"
OUTPUT_DIR="${2:-./output}"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV_PATH="${MOBY_DORK_VENV:-$REPO_DIR/.venv}"
THROTTLE_SECONDS="${MOBY_DORK_THROTTLE:-3}"   # crt.sh rate-limits hard

BLOB_DIR="$OUTPUT_DIR/blobs"
LOG_DIR="$OUTPUT_DIR/logs"
MANIFEST="$OUTPUT_DIR/harvest_manifest.jsonl"

if [[ ! -f "$TARGET_FILE" ]]; then
    echo "[-] Targets file '$TARGET_FILE' not found." >&2
    exit 1
fi
if [[ ! -x "$VENV_PATH/bin/python" ]]; then
    echo "[-] moby-dork virtualenv not found at '$VENV_PATH' (set MOBY_DORK_VENV)." >&2
    exit 1
fi

mkdir -p "$BLOB_DIR" "$LOG_DIR"
PYTHON="$VENV_PATH/bin/python"

# Call moby-dork through its main() so this works whether or not the
# package installed a "moby-dork" console command. main() returns the exit
# code, so pass it on: a parse error must not look like success.
run_moby_dork() {
    "$PYTHON" -c 'import sys; from moby_dork.cli import main; raise SystemExit(main(sys.argv[1:]))' "$@"
}

captured=0
failed=0
skipped=0

while IFS= read -r domain || [[ -n "$domain" ]]; do
    domain="$(printf '%s' "$domain" | tr -d '\r' | xargs)"
    [[ -z "$domain" || "$domain" == \#* ]] && continue

    domain="${domain,,}"
    if [[ ! "$domain" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ ]]; then
        echo "[!] Skipping '$domain': not a plain domain name." >&2
        skipped=$((skipped + 1))
        continue
    fi

    stamp="$(date -u +%Y%m%dT%H%M%SZ)"
    retrieved_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    rel_blob="blobs/${domain}_${stamp}.json"
    blob="$OUTPUT_DIR/$rel_blob"
    log="$LOG_DIR/${domain}_${stamp}.log"

    echo "[+] moby-dork: $domain"
    if run_moby_dork crtsh "$domain" --json > "$blob" 2> "$log" && [[ -s "$blob" ]]; then
        sha="$(sha256sum "$blob" | cut -d' ' -f1)"
        printf '{"domain": "%s", "retrieved_at_utc": "%s", "analysis_tier": "rule_based", "sha256": "%s", "file": "%s"}\n' \
            "$domain" "$retrieved_at" "$sha" "$rel_blob" >> "$MANIFEST"
        echo "[✓] $domain → $rel_blob"
        captured=$((captured + 1))
    else
        rm -f "$blob"
        echo "[!] $domain failed or returned nothing. See $log" >&2
        failed=$((failed + 1))
    fi

    sleep "$THROTTLE_SECONDS"
done < "$TARGET_FILE"

echo "--------------------------------------------------"
echo "[+] Batch finished."
echo "    Captured: $captured"
echo "    Failed:   $failed"
echo "    Skipped:  $skipped"
echo "    Manifest: $MANIFEST"

[[ $failed -eq 0 ]]
