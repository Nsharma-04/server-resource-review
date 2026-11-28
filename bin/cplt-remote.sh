#!/usr/bin/env bash
# =============================================================================
# cplt-remote.sh - run the toolkit over SSH against one or more cPanel accounts
#                  WITHOUT root (each account needs shell access + your key;
#                  jailed shells / CageFS are fine)
#
#   cplt-remote.sh -H server.example.com -p 22 -i ~/.ssh/key -u user1,user2 review
#   cplt-remote.sh -H server -u user1 traffic --days 3      # + block-candidates.txt
#   cplt-remote.sh -H server -u user1 harden                # dry-run
#   cplt-remote.sh -H server -u user1 harden --apply        # bot/scanner rules
#
# Options:
#   -H host   -p port (default 22)   -i identity file   -u users (comma list)
#   -o DIR    report directory (default ./cplt-reports-<timestamp>)
#   -J jump   ssh ProxyJump,  -P "cmd"  ssh ProxyCommand
# The engine is streamed via stdin; nothing is copied to the server.
# =============================================================================
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENGINE="$HERE/cplt-account.sh"
HOST=""; PORT=22; KEY=""; USERS=""; OUT="./cplt-reports-$(date +%Y%m%d-%H%M%S)"; JUMP=""; PROXYCMD=""
help() { sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; }

while getopts ":H:p:i:u:o:J:P:h" o; do
  case "$o" in
    H) HOST="$OPTARG" ;; p) PORT="$OPTARG" ;; i) KEY="$OPTARG" ;; u) USERS="$OPTARG" ;;
    o) OUT="$OPTARG" ;; J) JUMP="$OPTARG" ;; P) PROXYCMD="$OPTARG" ;;
    h|*) help; exit 0 ;;
  esac
done
shift $((OPTIND-1))
[ -n "$HOST" ] && [ -n "$USERS" ] && [ $# -gt 0 ] || { help; exit 64; }
CMD="$1"

SSH=(ssh -p "$PORT" -o BatchMode=yes -o ConnectTimeout=20 -o StrictHostKeyChecking=accept-new)
[ -n "$KEY" ] && SSH+=(-i "$KEY" -o IdentitiesOnly=yes)
[ -n "$JUMP" ] && SSH+=(-J "$JUMP")
[ -n "$PROXYCMD" ] && SSH+=(-o "ProxyCommand=$PROXYCMD")

mkdir -p "$OUT" && chmod 700 "$OUT"
IFS=, read -r -a UL <<< "$USERS"
quoted="$(printf '%q ' "$@")"
for u in "${UL[@]}"; do
  printf '%-20s ' "$u"
  # keepalives so long runs are not cut by idle NAT/firewall timeouts
  "${SSH[@]}" -o ServerAliveInterval=30 -o ServerAliveCountMax=10 -l "$u" "$HOST" "bash -s -- $quoted" < "$ENGINE" > "$OUT/$u.$CMD.txt" 2>&1
  rc=$?
  if [ "$rc" -eq 255 ]; then echo "SSH FAILED (key not authorised / shell disabled?)"; continue; fi
  echo "rc=$rc findings=$(grep -c '^\s*\[!\]' "$OUT/$u.$CMD.txt")  -> $OUT/$u.$CMD.txt"
done
case "$CMD" in
  traffic|review) echo; "$HERE/cplt-blocklist.sh" "$OUT"
                  echo "   give this file to the server admin (root): cplt-root.sh --block-ips FILE" ;;
esac
