#!/usr/bin/env bash
# =============================================================================
# cplt-blocklist.sh REPORT_DIR [ALLOWLIST_FILE]
#
# Merges the "BLOCK" lines of every *.traffic.txt / *.review.txt report in
# REPORT_DIR into REPORT_DIR/block-candidates.txt (CSF / Imunify: "IP # reason").
# An address flagged on several accounts is listed once, with every account.
# Addresses in ALLOWLIST_FILE (one IP per line, comments allowed) are dropped.
#
# Review the file, then block as root:
#   cplt-root.sh --block-ips REPORT_DIR/block-candidates.txt --yes
# =============================================================================
set -uo pipefail
DIR="${1:?usage: cplt-blocklist.sh REPORT_DIR [ALLOWLIST]}"; ALLOW="${2:-}"
OUTF="$DIR/block-candidates.txt"
allow_re='^$'
if [ -n "$ALLOW" ] && [ -f "$ALLOW" ]; then
  allow_re="$(sed 's/#.*//' "$ALLOW" | awk 'NF {print $1}' | sed 's/[.]/\\./g' | paste -sd'|')"
  [ -n "$allow_re" ] && allow_re="^($allow_re)$" || allow_re='^$'
fi

for f in "$DIR"/*.traffic.txt "$DIR"/*.review.txt; do
  [ -f "$f" ] || continue
  u="$(basename "$f")"; u="${u%.*.txt}"
  # "  BLOCK 1.2.3.4 # cplt reason" -> ip<TAB>user<TAB>reason
  sed -n 's/^  BLOCK \([^ ]*\) # cplt \(.*\)$/\1\t'"$u"'\t\2/p' "$f"
done | awk -F'\t' -v allow="$allow_re" -v d="$(date +%F)" '
  $1 ~ allow { next }
  { n[$1]++; why[$1] = why[$1] (why[$1] ? " | " : "") $2 ": " $3; if ($3 ~ /^REVIEW/) rev[$1] = 1 }
  END {
    printf "# cplt block candidates generated %s - REVIEW before blocking (ranges marked REVIEW are /16 networks)\n", d
    for (ip in n) printf "%s # cplt %s%s\n", ip, (n[ip] > 1 ? n[ip] " accounts - " : ""), why[ip]
  }' | { IFS= read -r header; printf '%s\n' "$header"; sort -t'#' -k2,2; } > "$OUTF"

echo "== $(($(wc -l < "$OUTF") - 1)) block candidates -> $OUTF"
grep -c 'REVIEW' "$OUTF" | xargs -I{} echo "   ({} are /16 ranges marked REVIEW: check they are not your customers' ISPs)"
