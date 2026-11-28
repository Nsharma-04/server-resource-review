#!/usr/bin/env bash
# =============================================================================
# cplt-root.sh - run the cPanel Load Toolkit across accounts AS ROOT
#
#   cplt-root.sh server                                  # PHP-FPM vs RAM, OOM, top users
#   cplt-root.sh --reseller RESELLER review              # every account + server, one folder
#   cplt-root.sh --users user1,user2 traffic --days 3    # load report + block candidates
#   cplt-root.sh --all wp                                # heavy WordPress parts everywhere
#   cplt-root.sh --users user1 harden                    # dry-run, then add --apply
#   cplt-root.sh --block-ips ips.txt [--ttl DAYS] --yes  # Imunify360 or CSF
#
# Each account is processed as its own user (runuser), so file ownership is
# preserved and wp-cli/uapi run in the right context. Reports are written to
# --out DIR (default /root/cplt-reports-<timestamp>).
# =============================================================================
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENGINE="$HERE/cplt-account.sh"
OUT="/root/cplt-reports-$(date +%Y%m%d-%H%M%S)"
USERS=(); RESELLER=""; ALL=0; PARALLEL=1; YES=0; BLOCK_FILE=""; DAYS=7; TTL_DAYS=0; ALLOW_WIDE=0

die()   { echo "error: $*" >&2; exit 1; }
usage() {
  sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'
  cat <<'EOF'
Options: --out DIR  --parallel N  --days N
         --block-ips FILE  lines like "IP", "IP/CIDR", "IP # comment" or a cplt report; IPv4 and IPv6
         --ttl DAYS        temporary block (default: permanent)
         --allow-wide      allow ranges wider than /16 (IPv4) or /32 (IPv6)
         --yes             actually block (default: show what would be blocked)
Every other option is passed to cplt-account.sh (see: cplt-account.sh --help).
EOF
  exit 0
}

{ [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; } && usage
# CPLT_TEST=1 lets the test suite run the IP checks without root
[ "$(id -u)" -eq 0 ] || [ "${CPLT_TEST:-0}" = 1 ] || die "must run as root"
[ -f "$ENGINE" ] || die "engine not found: $ENGINE"

ARGS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --reseller) RESELLER="${2:-}"; shift ;;
    --users)    IFS=, read -r -a USERS <<< "${2:-}"; shift ;;
    --all)      ALL=1 ;;
    --out)      OUT="${2:-}"; shift ;;
    --parallel) PARALLEL="${2:-}"; shift ;;
    --block-ips) BLOCK_FILE="${2:-}"; shift ;;
    --ttl)      TTL_DAYS="${2:-}"; shift ;;
    --allow-wide) ALLOW_WIDE=1 ;;
    --yes)      YES=1 ;;
    -h|--help)  usage ;;
    --days)     DAYS="${2:-}"; ARGS+=("--days" "${2:-}"); shift ;;
    --log)      ARGS+=("--log" "${2:-}"); shift ;;
    *)          ARGS+=("$1") ;;
  esac; shift
done
[[ "$DAYS" =~ ^[0-9]+$ ]] || die "--days needs a number"
[[ "$PARALLEL" =~ ^[1-9][0-9]*$ ]] || die "--parallel needs a number"
[[ "$TTL_DAYS" =~ ^[0-9]+$ ]] || die "--ttl needs a number of days"

# ---- IP blocking (no account selection needed) ------------------------------
ip2int() { local IFS=. a b c d; read -r a b c d <<< "$1"; echo $(( (10#$a<<24) + (10#$b<<16) + (10#$c<<8) + 10#$d )); }
in_cidr() { # ip cidr (IPv4 only)
  local ip="$1" net="${2%/*}" bits="${2#*/}" mask
  [ "$bits" = "$2" ] && bits=32
  mask=$(( bits == 0 ? 0 : (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF ))
  [ $(( $(ip2int "$ip") & mask )) -eq $(( $(ip2int "$net") & mask )) ]
}
valid_entry() { # prints a reason and returns 1 when the entry must not be blocked
  local e="$1" ip bits own
  ip="${e%/*}"; bits=""; [ "$ip" != "$e" ] && bits="${e#*/}"
  if [[ "$ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
    local o; for o in "${BASH_REMATCH[@]:1}"; do [ "$o" -le 255 ] || { echo "invalid"; return 1; }; done
    [ -z "$bits" ] || { [[ "$bits" =~ ^[0-9]+$ ]] && [ "$bits" -le 32 ]; } || { echo "invalid prefix"; return 1; }
    [ -n "$bits" ] && [ "$bits" -lt 16 ] && [ "$ALLOW_WIDE" -eq 0 ] && { echo "wider than /16 (use --allow-wide)"; return 1; }
    for own in 10.0.0.0/8 127.0.0.0/8 0.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10; do
      in_cidr "$ip" "$own" && { echo "private/reserved"; return 1; }
    done
    for own in $SERVER_IPS; do
      [[ "$own" == *.* ]] && in_cidr "$own" "$e" && { echo "contains this server's IP $own"; return 1; }
    done
    return 0
  fi
  if [[ "$ip" =~ ^[0-9a-fA-F:]+$ ]] && [[ "$ip" == *:* ]]; then
    [ -n "$bits" ] && [ "$bits" -lt 32 ] && [ "$ALLOW_WIDE" -eq 0 ] && { echo "wider than /32 (use --allow-wide)"; return 1; }
    [[ "${ip,,}" =~ ^(::1$|fe80:|fc|fd) ]] && { echo "private/link-local"; return 1; }
    for own in $SERVER_IPS; do [ "${own,,}" = "${ip,,}" ] && { echo "this server"; return 1; }; done
    return 0
  fi
  echo "not an IP"; return 1
}

if [ -n "$BLOCK_FILE" ]; then
  [ -r "$BLOCK_FILE" ] || die "cannot read $BLOCK_FILE"
  SERVER_IPS="${CPLT_SERVER_IPS:-$(hostname -I 2>/dev/null) $(cat /var/cpanel/mainip 2>/dev/null)}"
  if command -v imunify360-agent >/dev/null; then BACKEND=imunify
  elif command -v csf >/dev/null; then BACKEND=csf
  else die "neither imunify360-agent nor csf found"; fi
  # accept: "IP", "IP/24", "IP # comment", "  BLOCK IP # ..." (report lines)
  ROWS=()
  while IFS= read -r row; do [ -n "$row" ] && ROWS+=("$row"); done <<< "$(
    sed -E 's/^[[:space:]]*(BLOCK[[:space:]]+)?//' "$BLOCK_FILE" | awk '
      /^#/ || NF == 0 { next }
      { ip = $1; c = ""; i = index($0, "#"); if (i) c = substr($0, i + 1); gsub(/^[ \t]+|[ \t]+$/, "", c)
        if (!(ip in seen)) { seen[ip] = 1; print ip "\t" c } }')"
  OK=(); SKIPPED=0
  for row in "${ROWS[@]}"; do
    e="${row%%$'\t'*}"
    if why="$(valid_entry "$e")"; then OK+=("$row"); else
      [ "$why" = "not an IP" ] || echo "  skip $e: $why"; SKIPPED=$((SKIPPED+1)); fi
  done
  echo "Backend: $BACKEND   entries to block: ${#OK[@]}   skipped: $SKIPPED   ttl: $([ "$TTL_DAYS" -gt 0 ] && echo "$TTL_DAYS days" || echo permanent)"
  [ "${#OK[@]}" -gt 0 ] && printf '  %s\n' "${OK[@]%%$'\t'*}"
  [ "$YES" -eq 1 ] || { echo "Review the list, then re-run with --yes to block."; exit 0; }
  n=0
  for row in "${OK[@]}"; do
    e="${row%%$'\t'*}"; c="${row#*$'\t'}"; c="cplt $(date +%F) ${c:0:150}"
    if [ "$BACKEND" = imunify ]; then
      if [ "$TTL_DAYS" -gt 0 ]; then
        imunify360-agent blacklist ip add "$e" --comment "$c" --expiration "$(( $(date +%s) + TTL_DAYS*86400 ))" >/dev/null
      else imunify360-agent blacklist ip add "$e" --comment "$c" >/dev/null; fi
    else
      if [ "$TTL_DAYS" -gt 0 ]; then csf -td "$e" "$(( TTL_DAYS*86400 ))" "$c" >/dev/null
      else csf -d "$e" "$c" >/dev/null; fi
    fi && { echo "blocked $e"; n=$((n+1)); } || echo "FAILED $e"
  done
  echo "Blocked $n of ${#OK[@]} via $BACKEND."
  exit 0
fi

# ---- the command is the first argument that is not an option -----------------
CMD=""; REST=(); i=0
while [ "$i" -lt "${#ARGS[@]}" ]; do
  a="${ARGS[$i]}"
  case "$a" in
    --days|--log) REST+=("$a" "${ARGS[$((i+1))]:-}"); i=$((i+2)); continue ;;
    -*) REST+=("$a") ;;
    *)  if [ -z "$CMD" ]; then CMD="$a"; else REST+=("$a"); fi ;;
  esac
  i=$((i+1))
done
[ -n "$CMD" ] || die "no command given (server|review|usage|wp|traffic|harden)"
case "$CMD" in server|review|usage|wp|traffic|harden) ;; *) die "unknown command: $CMD" ;; esac
mkdir -p "$OUT" && chmod 700 "$OUT"

# ---- server: once, as root ---------------------------------------------------
if [ "$CMD" = server ]; then
  bash "$ENGINE" server "${REST[@]}" | tee "$OUT/server.txt"
  echo "Report: $OUT/server.txt"
  exit 0
fi

# ---- account selection -------------------------------------------------------
if [ -n "$RESELLER" ]; then
  USERS=()
  while IFS= read -r u; do [ -n "$u" ] && USERS+=("$u"); done <<< "$(awk -F': ' -v r="$RESELLER" '$2==r {print $1}' /etc/trueuserowners | sort -u)"
  # include the reseller's own cPanel account
  grep -q "^$RESELLER:" /etc/trueuserowners && ! printf '%s\n' "${USERS[@]:-}" | grep -qx "$RESELLER" && USERS+=("$RESELLER")
elif [ "$ALL" -eq 1 ]; then
  USERS=()
  while IFS= read -r u; do [ -n "$u" ] && USERS+=("$u"); done <<< "$(cut -d: -f1 /etc/trueuserowners | sort -u)"
fi
[ "${#USERS[@]}" -gt 0 ] || die "no accounts selected (use --reseller, --users or --all)"
ARGS=("$CMD" "${REST[@]}")
echo "accounts (${#USERS[@]}): ${USERS[*]}"
echo "command: ${ARGS[*]}   reports: $OUT"

# ---- run engine as each user -------------------------------------------------
run_one() {
  local u="$1" home rc
  home="$(getent passwd "$u" | cut -d: -f6)"; [ -d "$home" ] || { echo "skip $u (no home)"; return; }
  runuser -u "$u" -- env HOME="$home" PATH="/usr/local/bin:/usr/bin:/bin:/usr/local/cpanel/3rdparty/bin" \
    bash -s -- "${ARGS[@]}" < "$ENGINE" > "$OUT/$u.$CMD.txt" 2>&1
  rc=$?
  printf '%-20s rc=%s  findings: %s\n' "$u" "$rc" "$(grep -c '^\s*\[!\]' "$OUT/$u.$CMD.txt")"
}
for u in "${USERS[@]}"; do
  run_one "$u" &
  while [ "$(jobs -rp | wc -l)" -ge "$PARALLEL" ]; do wait -n; done
done
wait

case "$CMD" in
  review)  echo; echo "== server level"; bash "$ENGINE" server --days "$DAYS" > "$OUT/server.txt" 2>&1
           printf '%-20s findings: %s\n' "(server)" "$(grep -c '^\s*\[!\]' "$OUT/server.txt")" ;;
esac
case "$CMD" in
  review|traffic) echo; "$HERE/cplt-blocklist.sh" "$OUT"
                  echo "   review, then: $0 --block-ips $OUT/block-candidates.txt --yes" ;;
esac
echo "Reports: $OUT"
