#!/usr/bin/env bash
# =============================================================================
# cplt-account.sh - cPanel Load Toolkit, per-account engine
#
# Finds out why a cPanel account (or the server) uses too much CPU / RAM, and
# fixes the safe parts. Runs INSIDE one cPanel account as that user, also in
# jailed shells (CageFS / jailshell). Self-contained, so it can be piped:
#     ssh user@host 'bash -s -- review' < cplt-account.sh
#
# Commands (all read-only except harden --apply):
#   review    Everything below for this account, with one plain-language summary
#   usage     cPanel / CloudLinux resource usage (LVE limits), busy processes,
#             huge error_log files
#   wp        Heavy WordPress parts: autoloaded options, transients, WP-Cron
#             backlog, Action Scheduler, biggest tables, page/object cache
#   traffic   Access-log load analysis: brute force, bad bots, crawl traps,
#             scanners, floods, duplicate WP-Cron, log gaps; block candidates
#   harden    Bot/scanner/xmlrpc rules, uploads PHP lock, robots.txt and a
#             single locked WP-Cron (DRY-RUN unless --apply; --undo reverts)
#   server    Server level (best as root): PHP-FPM max_children vs RAM, pools
#             that hit max_children, OOM kills, load, top users, slow MySQL
# =============================================================================
set -uo pipefail

CPLT_VERSION="1.0.1"
H="${CPLT_HOME:-$HOME}"
TODAY="$(date +%Y%m%d)"
HBAK="$H/cplt-harden-backup-$TODAY"
HSTATE="$H/.cplt-harden-state"
APPLY=0
LOG_DAYS=7
LOG_FILES=()
UNDO=0
LOGIN_FILTER=0
KEEP_XMLRPC=0
NO_CRON=0
BLOCK_AI=0
WP_CLEANUP=0
IN_REVIEW=0
FINDINGS=0
BLOCKN=0
declare -A CATS=()
CUR_CAT=""

# Server-level inputs (overridable for tests and unusual layouts)
PROC="${CPLT_PROC:-/proc}"
FPM_CONF_GLOB="${CPLT_FPM_CONF:-/opt/cpanel/ea-php*/root/etc/php-fpm.d/*.conf}"
FPM_LOG_GLOB="${CPLT_FPM_LOG:-/opt/cpanel/ea-php*/root/usr/var/log/php-fpm/error.log}"
PHP_RAM_PCT="${CPLT_PHP_RAM_PCT:-60}"   # share of RAM PHP may use; the rest is for MySQL, web server, cache

# Crawlers that ignore crawl budgets and hammer uncached pages. Search engines
# (Googlebot, Bingbot, ...) are NOT listed here.
BAD_BOTS='MJ12bot|DotBot|SemrushBot|AhrefsBot|SERankingBacklinksBot|DataForSeoBot|BLEXBot|PetalBot|Bytespider|MegaIndex|serpstatbot|barkrowler|ZoominfoBot|Seekport|Timpibot|ImagesiftBot'
# AI crawlers: only blocked with --block-ai-crawlers (a business decision).
AI_BOTS='GPTBot|CCBot|ClaudeBot|anthropic-ai|PerplexityBot|Amazonbot|meta-externalagent|Google-Extended|Applebot-Extended'
# Tools used by vulnerability scanners and spam bots (blocked for GET/HEAD only,
# so payment-gateway webhooks that POST with a generic client still work).
SCAN_TOOLS='Go-http-client|python-requests|aiohttp|libwww-perl|Scrapy|zgrab|masscan|Nuclei|nikto|sqlmap|WPScan'
# Query strings that generate endless uncached pages (The Events Calendar,
# WooCommerce filters/cart, YITH compare/wishlist).
TRAP_QS='ical|outlook-ical|tribe-bar-date|eventDisplay|tribe_events_cat|add-to-cart|remove_item|add_to_wishlist|yith-woocompare[a-z_]*|orderby|filter_[a-z_]+|min_price|max_price'
HARDEN_BEGIN='# BEGIN cplt-harden'
HARDEN_END='# END cplt-harden'

# ---------------------------------------------------------------------------
# helpers
#
# Jailed shells (CageFS / jailshell) have no /dev/fd, so bash process
# substitution does not work there. Loops read from here-strings instead:
#     while IFS= read -r x; do [ -n "$x" ] || continue; ...; done <<< "$(cmd)"
# ---------------------------------------------------------------------------
say()     { printf '%s\n' "$*"; }
section() { printf '\n==== %s\n' "$*"; }
hit()     { FINDINGS=$((FINDINGS+1)); [ -n "$CUR_CAT" ] && CATS[$CUR_CAT]=$(( ${CATS[$CUR_CAT]:-0} + 1 )); printf '  [!] %s\n' "$*"; }
info()    { printf '  [-] %s\n' "$*"; }
ok()      { printf '  [ok] %s\n' "$*"; }
have()    { command -v "$1" >/dev/null 2>&1; }
rel()     { local p="$1"; printf '%s' "${p#"$H"/}"; }
isnum()   { [[ "${1:-}" =~ ^[0-9]+$ ]]; }
# cat_section KEY "Section title": start a section whose [!] hits are counted under KEY
cat_section() { CUR_CAT="$1"; section "$2"; }
pct()  { [ "${2:-0}" -gt 0 ] 2>/dev/null && echo $(( $1 * 100 / $2 )) || echo 0; }
fmt_ts() { date -u -d "@$1" '+%F %H:%M' 2>/dev/null || echo "$1"; }
human_kb() { awk -v k="${1:-0}" 'BEGIN { if (k >= 1048576) printf "%.1f GB", k/1048576; else if (k >= 1024) printf "%.0f MB", k/1024; else printf "%d KB", k }'; }

usage() {
  sed -n '3,22p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//'
  cat <<EOF
Options:
  --days N               (traffic, usage, server) days of logs to inspect (default 7)
  --log FILE             (traffic) analyse this log file instead of ~/access-logs (repeatable, .gz ok)
  --apply                (harden) actually change files; default is dry-run
  --undo                 (harden) remove everything harden added (with --apply)
  --login-filter         (harden) refuse wp-login.php POSTs that do not come from the login page
  --keep-xmlrpc          (harden) do not block xmlrpc.php (needed by Jetpack and the WordPress apps)
  --block-ai-crawlers    (harden) also block AI crawlers (GPTBot, ClaudeBot, CCBot, ...)
  --no-cron              (harden) leave WP-Cron settings alone
  --wp-cleanup           (harden) also delete expired WordPress transients (cache rows)
  --version

Environment: CPLT_ALLOW="ip ip ..." IPs that must never be listed as block candidates.
EOF
}

# act "<description>" cmd args...   -> runs only with --apply
act() {
  local desc="$1"; shift
  if [ "$APPLY" -eq 1 ]; then
    if "$@"; then say "  [+] $desc"; else say "  [x] FAILED: $desc"; fi
  else
    say "  [dry-run] would: $desc"
  fi
}

# ---------------------------------------------------------------------------
# Document roots: uapi (as user) -> cPanel userdata -> filesystem fallback
# ---------------------------------------------------------------------------
DOCROOTS=()
declare -A DOMAIN_OF=()   # docroot -> first domain served from it (for the HTTP 500 check)
# uapi DomainInfo domains_data -> "docroot<TAB>domain<TAB>ip", one line per domain
domain_rows() {
  have uapi || return 0
  uapi DomainInfo domains_data --output=json 2>/dev/null | tr -d '\n' | sed 's/{/\n{/g' | awk '
    function field(k,   re, v) {
      re = "\"" k "\":\"[^\"]*\""
      if (!match($0, re)) return ""
      v = substr($0, RSTART + length(k) + 4, RLENGTH - length(k) - 5); gsub(/\\\//, "/", v); return v
    }
    { d = field("documentroot"); if (d != "") printf "%s\t%s\t%s\n", d, field("domain"), field("ip") }'
}
# this server's own addresses (hostname -I does not work in jailed shells)
server_ips() {
  { hostname -I 2>/dev/null; cat /var/cpanel/mainip 2>/dev/null; echo; domain_rows | cut -f3; } |
    tr ' \t' '\n\n' | grep -E '^[0-9a-fA-F.:]+$' | sort -u | tr '\n' ' '
}
discover_docroots() {
  local list="" d dom
  while IFS=$'\t' read -r d dom _; do
    [ -n "$d" ] || continue
    list="$list$d"$'\n'
    [ -n "$dom" ] && [ -z "${DOMAIN_OF[$d]:-}" ] && DOMAIN_OF[$d]="$dom"
  done <<< "$(domain_rows)"
  if [ -z "$list" ] && [ -d "/var/cpanel/userdata/$(id -un)" ]; then
    list="$(grep -h '^documentroot:' /var/cpanel/userdata/"$(id -un)"/* 2>/dev/null | awk '{print $2}')"
  fi
  if [ -z "$list" ]; then
    list="$(find "$H" -maxdepth 2 -mindepth 1 -type d \( -name mail -o -name '.*' -o -name 'cplt-*' \) -prune -o \
            -type f \( -name index.php -o -name index.html -o -name wp-config.php \) -printf '%h\n' 2>/dev/null)"
    [ -d "$H/public_html" ] && list="$list"$'\n'"$H/public_html"
  fi
  DOCROOTS=()
  while IFS= read -r d; do
    [ -n "$d" ] && [ -d "$d" ] && DOCROOTS+=("$d")
  done <<< "$(printf '%s\n' "$list" | sed '/^$/d' | sort -u)"
}

is_wp() { [ -f "$1/wp-config.php" ] || { [ -f "$(dirname "$1")/wp-config.php" ] && [ -f "$1/wp-settings.php" ]; }; }
wpc()   { ( cd "$1" && timeout 120 wp --skip-plugins --skip-themes "${@:2}" 2>/dev/null ); }

# ---------------------------------------------------------------------------
# Plain-language summary: what each finding means and the next step
# ---------------------------------------------------------------------------
print_advice() {
  [ "${#CATS[@]}" -eq 0 ] && { say "  Nothing that needs action was found."; block_hint; return 0; }
  say "What this means and what to do:"
  local c
  for c in s_oom s_fpm s_maxch s_mem s_load s_mysql u_lve u_proc u_errlog \
           t_login t_xml t_bots t_trap t_scan t_flood t_cron t_gap \
           w_autoload w_transient w_cron w_as w_cache w_debug; do
    [ -n "${CATS[$c]:-}" ] || continue
    case "$c" in
      s_oom)   say "  * The kernel killed processes because the server ran out of memory (OOM)."
               say "      -> lower PHP-FPM pm.max_children (see the budget above), then find the busy account in 'Top users' and run 'review' for it.";;
      s_fpm)   say "  * PHP-FPM may start more PHP workers than the RAM can hold, so a traffic spike ends in swapping or OOM kills."
               say "      -> WHM > MultiPHP Manager > System PHP-FPM Settings / per-domain settings: lower pm.max_children until the total fits the budget; use pm = ondemand for small sites.";;
      s_maxch) say "  * Some sites used all their PHP workers: visitors waited or got 503 errors."
               say "      -> first remove junk traffic for that account ('traffic', then 'harden --apply'); raise max_children only if the RAM budget allows.";;
      s_mem)   say "  * Little free memory or heavy swap use: everything slows down. -> see PHP-FPM budget and Top users; check MySQL buffer sizes.";;
      s_load)  say "  * The load is higher than the CPU cores can handle. -> 'Top users' shows which account; run 'review' for it.";;
      s_mysql) say "  * Long-running MySQL queries. -> check the database named above; often wp_options or Action Scheduler bloat ('wp' command) or a plugin without indexes.";;
      u_lve)   say "  * The account reaches its CloudLinux limits (CPU / memory / entry processes): visitors see '508 Resource Limit Reached'."
               say "      -> remove the cause first (bots, cron, heavy plugins below); raise the limits only if real visitors need it.";;
      u_proc)  say "  * PHP processes run for minutes: usually a stuck cron job, an import or a slow external API. -> check the command line shown; fix or disable the plugin task.";;
      u_errlog) say "  * Huge error_log / debug.log files: PHP writes a warning on every request. -> fix the warnings (or turn off WP_DEBUG_LOG), then delete the old log.";;
      t_login) say "  * Password-guessing bots hit wp-login.php and every attempt runs WordPress."
               say "      -> 'harden --apply --login-filter' refuses POSTs that do not come from the login page;"
               say "         at server level enable cPHulk/LFD/Imunify brute-force protection, and use 2FA.";;
      t_xml)   say "  * Bots POST to xmlrpc.php (password guessing or pingback abuse). -> 'harden --apply' blocks xmlrpc.php (left open automatically when Jetpack is installed).";;
      t_bots)  say "  * SEO/scraper bots (MJ12bot, DotBot, Semrush ...) use CPU but bring no visitors. -> 'harden --apply' blocks them (search engines are not blocked).";;
      t_trap)  say "  * Crawlers loop through calendar/shop filter URLs that are never cached. -> 'harden --apply' answers 403 to bots on those URLs and adds robots.txt rules.";;
      t_scan)  say "  * Scanners look for .env/.git/backup files and WordPress renders a full 404 page for each. -> 'harden --apply' answers them with a cheap static 404.";;
      t_flood) say "  * Single IPs flood the site or send fake referrers. -> block the listed IPs (cplt-root.sh --block-ips) after review.";;
      t_cron)  say "  * WP-Cron runs from page loads and from a system cron, so jobs pile up after an outage. -> 'harden --apply' fixes it.";;
      t_gap)   say "  * The logs stop for 15+ minutes on a busy site: the site was probably down. -> as root run 'server' and compare OOM kills / max_children warnings with these times.";;
      w_autoload) say "  * WordPress loads a large block of 'autoloaded' options on every request. -> check the biggest options listed; remove leftovers of deleted plugins, or set them to autoload=no (back up the database first).";;
      w_transient) say "  * Thousands of expired transients (cache rows) fill wp_options. -> 'harden --apply --wp-cleanup' deletes the expired ones; a persistent object cache (Redis) stops the growth.";;
      w_cron)  say "  * Scheduled tasks (WP-Cron) are late or piling up. -> 'harden --apply' sets one locked system cron; remove plugins that schedule the hooks shown thousands of times.";;
      w_as)    say "  * WooCommerce Action Scheduler has a backlog or a huge table. -> WooCommerce > Status > Scheduled Actions: fix failing actions; old completed ones can be purged.";;
      w_cache) say "  * No page cache found: every visit runs PHP and MySQL. -> enable LiteSpeed Cache (LiteSpeed servers) or another page cache, unless the server already caches pages.";;
      w_debug) say "  * WP_DEBUG is on for a live site. -> set it to false in wp-config.php; it slows PHP and fills debug.log.";;
    esac
  done
  block_hint
  return 0
}
block_hint() {
  if [ "$BLOCKN" -gt 0 ]; then
    say "  $BLOCKN block candidate(s) are listed above. Review them, then block as root:"
    say "      grep '^  BLOCK ' REPORT | sed 's/^  BLOCK //' > ips.txt && cplt-root.sh --block-ips ips.txt"
  fi
  return 0
}
finish() { # end of a command: one summary (review prints its own at the very end)
  [ "$IN_REVIEW" -eq 1 ] && return 0
  CUR_CAT=""; section "SUMMARY"; say "  findings: $FINDINGS"; print_advice
}

# ---------------------------------------------------------------------------
# usage - what the account is using right now (read-only)
# ---------------------------------------------------------------------------
# uapi ResourceUsage get_usages -> "id<TAB>description<TAB>usage<TAB>maximum"
resource_rows() {
  uapi --output=json ResourceUsage get_usages 2>/dev/null | tr -d '\n' | sed 's/},{/}\n{/g' | awk '
    function field(k,   re, v) {
      re = "\"" k "\":(\"[^\"]*\"|[0-9.]+|null)"
      if (!match($0, re)) return ""
      v = substr($0, RSTART + length(k) + 3, RLENGTH - length(k) - 3); gsub(/"/, "", v)
      return v == "null" ? "" : v
    }
    { id = field("id"); if (id == "") next
      printf "%s\t%s\t%s\t%s\n", id, field("description"), field("usage"), field("maximum") }'
}

cmd_usage() {
  [ "$IN_REVIEW" -eq 1 ] || say "cPanel Load Toolkit v$CPLT_VERSION - usage  account=$(id -un) date=$(date '+%F %T %Z')"
  local id desc use max p n f me
  me="$(id -un)"
  cat_section u_lve "Resource limits (cPanel / CloudLinux LVE)"
  if have uapi; then
    n=0
    while IFS=$'\t' read -r id desc use max; do
      [ -n "$id" ] || continue
      case "$id" in lve*|*entry*|*nproc*|*memory*|*cpu*) ;; *) continue ;; esac
      n=$((n+1))
      use="${use%%.*}"; max="${max%%.*}"
      if isnum "$use" && isnum "$max" && [ "$max" -gt 0 ]; then
        p="$(pct "$use" "$max")"
        if [ "$p" -ge 90 ]; then hit "$desc: $use of $max ($p%)"; else printf '  %-34s %s of %s (%s%%)\n' "$desc" "$use" "$max" "$p"; fi
      else
        printf '  %-34s %s\n' "$desc" "${use:-?}"
      fi
    done <<< "$(resource_rows)"
    [ "$n" -eq 0 ] && info "no CPU/memory limits reported (CloudLinux LVE not in use)"
  else
    info "uapi not available"
  fi
  if have lveinfo; then
    say "  LVE history (faults = times a limit was hit):"
    lveinfo --user "$me" --period "${LOG_DAYS}d" 2>/dev/null | head -12 | sed 's/^/    /'
  fi

  cat_section u_proc "Busiest processes of this account"
  local out pid cpu rss et args
  # leave out this script and the commands it runs for this list
  out="$(ps -u "$me" -o pid=,pcpu=,rss=,etimes=,args= --sort=-pcpu 2>/dev/null |
         grep -vE 'cplt-account\.sh|bash -s -- |[0-9] ps -u |[0-9] head -[0-9]+$|[0-9] grep -vE ' | head -15)"
  if [ -z "$out" ]; then info "no busy processes (or the process list is not available)"; else
    printf '  %7s %5s %8s %8s  %s\n' PID CPU% RSS SECONDS COMMAND
    while read -r pid cpu rss et args; do
      [ -n "$pid" ] || continue
      printf '  %7s %5s %8s %8s  %.80s\n' "$pid" "$cpu" "$(human_kb "$rss")" "$et" "$args"
      if [[ "$args" =~ (php|lsphp) ]] && isnum "$et" && [ "$et" -ge 300 ]; then
        hit "PHP process $pid has been running for $((et / 60)) min: $(printf '%.80s' "$args")"
      fi
    done <<< "$out"
  fi

  cat_section u_errlog "Large PHP error logs in the website folders (50 MB+)"
  n=0
  while IFS= read -r f; do
    [ -n "$f" ] || continue; n=$((n+1))
    hit "$(du -h "$f" 2>/dev/null | cut -f1) $(rel "$f")"
  done <<< "$(find "${DOCROOTS[@]}" -xdev -type f \( -name error_log -o -name 'php_errorlog' -o -name debug.log \) -size +50M 2>/dev/null | head -20)"
  [ "$n" -eq 0 ] && ok "none"
  finish
}

# ---------------------------------------------------------------------------
# wp - heavy WordPress parts (read-only)
# ---------------------------------------------------------------------------
wp_load_checks() { # docroot
  local d="$1" pre bytes cnt name size total expired over oldest hooks pend failed rows x
  pre="$(wpc "$d" db prefix)"
  if [ -z "$pre" ] || ! [[ "$pre" =~ ^[A-Za-z0-9_]+$ ]]; then info "wp-cli cannot read this site (database down or wp-config error)"; return; fi
  info "WordPress $(wpc "$d" core version), $(wpc "$d" plugin list --status=active --field=name | sed '/^$/d' | wc -l) active plugins"

  CUR_CAT=w_autoload
  read -r bytes cnt <<< "$(wpc "$d" db query "SELECT COALESCE(SUM(LENGTH(option_value)),0), COUNT(*) FROM ${pre}options WHERE autoload IN ('yes','on','auto','auto-on')" --skip-column-names)"
  if isnum "${bytes:-}"; then
    if [ "$bytes" -ge 800000 ]; then hit "autoloaded options: $((bytes / 1024)) KB in ${cnt:-?} rows, loaded on every request (WordPress warns above 800 KB)"
    else ok "autoloaded options: $((bytes / 1024)) KB in ${cnt:-?} rows"; fi
    say "    biggest autoloaded options:"
    while IFS=$'\t' read -r name size; do
      [ -n "$name" ] || continue
      printf '      %8s KB  %s\n' "$(( ${size:-0} / 1024 ))" "$name"
    done <<< "$(wpc "$d" db query "SELECT option_name, LENGTH(option_value) FROM ${pre}options WHERE autoload IN ('yes','on','auto','auto-on') ORDER BY LENGTH(option_value) DESC LIMIT 8" --skip-column-names)"
  fi

  CUR_CAT=w_transient
  read -r total expired <<< "$(wpc "$d" db query "SELECT COUNT(*), COALESCE(SUM(option_name LIKE '\\_transient\\_timeout\\_%' AND option_value < UNIX_TIMESTAMP()),0) FROM ${pre}options WHERE option_name LIKE '\\_transient\\_%' OR option_name LIKE '\\_site\\_transient\\_%'" --skip-column-names)"
  if isnum "${total:-}"; then
    if isnum "${expired:-}" && [ "$expired" -ge 1000 ]; then hit "$expired expired transients ($total transient rows in total)"
    else ok "$total transient rows, ${expired:-0} expired"; fi
  fi

  CUR_CAT=w_cron
  x="$(wpc "$d" cron event list --fields=hook,next_run_gmt --format=csv)"
  if [ -n "$x" ]; then
    IFS=$'\t' read -r total over oldest <<< "$(printf '%s\n' "$x" | awk -F, -v lim="$(date -u -d '-1 hour' '+%F %T')" '
      NR > 1 && NF { t++; if ($2 < lim) { o++; if (old == "" || $2 < old) { old = $2; oh = $1 } } }
      END { printf "%d\t%d\t%s\n", t, o, (o ? oh " was due " old " UTC" : "") }')"
    say "    WP-Cron: $total scheduled events, $over overdue by more than 1 hour${oldest:+ (oldest: $oldest)}"
    if [ "$over" -ge 20 ]; then hit "WP-Cron backlog: $over events are overdue (cron does not run, or jobs fail/time out)"
    elif [ "$total" -ge 5 ] && [ "$over" -eq "$total" ]; then
      hit "none of the $total WP-Cron events ran on time: WP-Cron is not running (no visitors and no system cron, or DISABLE_WP_CRON without a cron job)"
    fi
    [ "$total" -ge 1000 ] && hit "$total WP-Cron events: a plugin schedules the same job over and over (the cron list is autoloaded)"
    hooks="$(printf '%s\n' "$x" | awk -F, 'NR>1 && NF {print $1}' | sort | uniq -c | sort -rn | head -5)"
    say "    most scheduled hooks:"; printf '%s\n' "$hooks" | sed 's/^/     /'
  fi

  CUR_CAT=w_as
  if [ -n "$(wpc "$d" db query "SHOW TABLES LIKE '${pre}actionscheduler_actions'" --skip-column-names)" ]; then
    read -r pend failed rows <<< "$(wpc "$d" db query "SELECT COALESCE(SUM(status='pending' AND scheduled_date_gmt < UTC_TIMESTAMP() - INTERVAL 1 HOUR),0), COALESCE(SUM(status='failed'),0), COUNT(*) FROM ${pre}actionscheduler_actions" --skip-column-names)"
    say "    Action Scheduler: ${rows:-?} rows, ${pend:-?} pending past due, ${failed:-?} failed"
    isnum "${pend:-}" && [ "$pend" -ge 100 ] && hit "Action Scheduler backlog: $pend actions are overdue"
    isnum "${rows:-}" && [ "$rows" -ge 500000 ] && hit "Action Scheduler table has $rows rows (old actions are not purged)"
  fi

  CUR_CAT=""
  say "    biggest tables (MB):"
  wpc "$d" db query "SELECT table_name, ROUND((data_length+index_length)/1048576) FROM information_schema.tables WHERE table_schema=DATABASE() ORDER BY (data_length+index_length) DESC LIMIT 5" --skip-column-names |
    awk -F'\t' 'NF {printf "      %6s  %s\n", $2, $1}'

  CUR_CAT=w_cache
  if [ -f "$d/wp-content/advanced-cache.php" ] || grep -qsi 'LSCACHE' "$d/.htaccess"; then ok "page cache present"
  else hit "no page cache found (advanced-cache.php or LiteSpeed Cache): every visit runs PHP"; fi
  [ -f "$d/wp-content/object-cache.php" ] && ok "persistent object cache drop-in present"

  CUR_CAT=w_debug
  x="$(wpc "$d" config get WP_DEBUG)"
  case "$x" in 1|true) hit "WP_DEBUG is on";; esac
  CUR_CAT=""
}

cmd_wp() {
  [ "$IN_REVIEW" -eq 1 ] || say "cPanel Load Toolkit v$CPLT_VERSION - wp  account=$(id -un)"
  local d n=0
  section "WordPress sites"
  if ! have wp; then info "wp-cli (wp) not found: WordPress checks skipped"; finish; return 0; fi
  for d in "${DOCROOTS[@]}"; do
    is_wp "$d" || continue
    n=$((n+1)); section "WordPress: $(rel "$d")"
    wp_load_checks "$d"
  done
  [ "$n" -eq 0 ] && info "no WordPress sites found"
  finish
}

# ---------------------------------------------------------------------------
# traffic - what is loading the server (read-only)
# ---------------------------------------------------------------------------
# One pass over combined-format access logs. Emits tab-separated records
# (TAG<TAB>count<TAB>...) that cmd_traffic turns into a report. Portable awk
# (no gawk extensions) so it runs on mawk/busybox too.
TRAFFIC_AWK=$(cat <<'AWK'
function epoch(s,   a, y, m) {            # 26/Nov/2026:16:19:49 -> seconds (zone ignored)
  split(s, a, /[\/:]/); m = MON[a[2]]; y = a[3] + 0
  if (m <= 2) { y--; m += 12 }
  return ((365*y + int(y/4) - int(y/100) + int(y/400) + int((153*(m-3)+2)/5) + a[1] - 719469) * 86400 + a[4]*3600 + a[5]*60 + a[6])
}
function flush_file(   i, rate) {
  if (fname != "" && fn >= 500 && fprev > ffirst) {
    rate = fn / ((fprev - ffirst) / 60)
    if (rate >= 1) for (i = 1; i <= ng; i++) print "GAP\t" G[i]
  }
  ng = 0; fn = 0; fprev = 0; ffirst = 0
}
function v4(ip) { return ip ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ }
function r16(ip,   o) { split(ip, o, "."); return o[1] "." o[2] ".0.0/16" }
function private(ip) { return ip ~ /^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|::1$|[fF][cCdD][0-9a-fA-F]*:|[fF][eE]80:)/ }
function goodbot(ua) { return tolower(ua) ~ /googlebot|bingbot|applebot|yandexbot|baiduspider|duckduckbot|google-inspectiontool|adsbot-google/ }
BEGIN {
  FS = "\""
  split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", mn, " ")
  for (i = 1; i <= 12; i++) MON[mn[i]] = i
  badre = tolower(BADBOTS); toolre = tolower(TOOLS); trapre = "(^|&)(" tolower(TRAPQS) ")="
  n = split(ALLOW, al, /[ ,\n\t]+/); for (i = 1; i <= n; i++) if (al[i] != "") ALLOWED[al[i]] = 1
}
/^##CPLT-FILE / { flush_file(); fname = substr($0, 13); next }
{
  if (split($1, h, " ") < 4) next
  ip = h[1]; ts = h[4]; sub(/^\[/, "", ts)
  t = epoch(ts); if (t < CUTOFF) next
  split($2, r, " "); meth = r[1]; url = r[2]
  split($3, s, " "); st = s[1]; sz = s[2] + 0
  ref = $4; ua = $6; lua = tolower(ua)
  p = index(url, "?")
  if (p) { path = substr(url, 1, p - 1); q = tolower(substr(url, p + 1)) } else { path = url; q = "" }
  lpath = tolower(path)

  total++; HOUR[int(t / 3600)]++
  if (!first || t < first) first = t
  if (t > last) last = t
  if (fprev && t - fprev >= GAPMIN * 60) G[++ng] = fname "\t" fprev "\t" t
  if (t > fprev) fprev = t
  if (!ffirst) ffirst = t
  fn++

  static = (lpath ~ /\.(css|js|mjs|png|jpe?g|gif|svg|webp|avif|ico|bmp|woff2?|ttf|otf|eot|mp4|webm|mp3|pdf|txt|map)$/)
  IPN[ip]++; if (!(ip in IPUA)) IPUA[ip] = ua
  if (!static) {
    dyn++
    pat = lpath
    gsub(/[0-9][0-9][0-9][0-9]-[0-9][0-9](-[0-9][0-9])?/, "{date}", pat)
    gsub(/\/page\/[0-9]+/, "/page/N", pat)
    k = split(pat, seg, "/")
    if (k > 4) pat = "/" seg[2] "/" seg[3] "/" seg[4] "/..."
    URLS[meth " " pat]++
    m = int(t / 60)
    if (LM[ip] != m) { LM[ip] = m; CM[ip] = 0 }
    if (++CM[ip] > MAXPM[ip]) MAXPM[ip] = CM[ip]
    # wp-admin list screens use orderby= too: those are editors, not crawlers
    if (lpath !~ /\/wp-admin\// && (q != "" && q ~ trapre || lpath ~ /\/events\/(photo|list|summary|day|week|month|featured|category)\//)) {
      CRAWL[ip]++; TRAPN++; if (!(ip in CUA)) CUA[ip] = ua
    }
  }
  if (meth == "POST" && lpath ~ /(^|\/)wp-login\.php$/) {
    LOGIN[ip]++; LOGINT++; LST[st]++; if (!(ip in LUA)) LUA[ip] = ua
    if (st == "302") SAFE[ip] = 1                    # successful login (or post password): never block
  }
  if (meth == "GET" && st == "200" && !static && lpath ~ /\/wp-admin\// &&
      lpath !~ /(admin-ajax|admin-post|load-styles|load-scripts|install|setup-config|upgrade)\.php$/) SAFE[ip] = 1
  if (meth == "POST" && lpath ~ /(^|\/)xmlrpc\.php$/) XML[ip]++
  if (badre != "" && match(lua, badre)) { b = substr(ua, RSTART, RLENGTH); BOT[b]++; if (!static) BOTD[b]++ }
  if (lua == "" || lua == "-") TOOL["(empty user agent)"]++
  else if (toolre != "" && match(lua, toolre)) TOOL[substr(ua, RSTART, RLENGTH)]++
  if (lpath ~ /(^|\/)\.(env|git|svn|hg|aws|ssh|ds_store|vscode|idea)/ ||
      lpath ~ /\.(ya?ml|sql|sql\.gz|tar\.gz|bak|old|orig|save|swp|zip|rar|7z|tar|tgz|log|ini|lock|conf|config|dist)$/ ||
      lpath ~ /(^|\/)(phpinfo|info|php-info|adminer|shell|wso|alfa|sf|wp-crons|xmlrpcs|backup|dump)\.php$/ ||
      lpath ~ /(^|\/)wp-config\.(php\.|bak|old|txt|save)/ ||
      lpath ~ /(^|\/)(secrets|credentials|appsettings|composer|package|auth|firebase|sftp-config)\.json$/ ||
      lpath ~ /\/(_profiler|_status|actuator|server-status|phpunit|debug)(\/|$)/) {
    PROBE[ip]++; PROBET++; if (!(ip in PUA)) PUA[ip] = ua
    if (st == "404") { P404++; P404SZ += sz }
  }
  if (path == "/" && ref ~ /^https?:\/\/[^\/]+\/.*(\.php|wp-content|wp-includes)/) REFS[ip]++
  if (lpath ~ /(^|\/)wp-cron\.php$/) { if (lua ~ /^wordpress\//) CRONWP++; else CRONSYS++ }
}
END {
  flush_file()
  printf "TOT\t%d\t%d\t%d\t%d\n", total, dyn, first, last
  for (k in HOUR) printf "HOUR\t%d\t%d\n", HOUR[k], k
  for (k in URLS) printf "URL\t%d\t%s\n", URLS[k], k
  for (k in IPN) printf "IP\t%d\t%s\t%d\t%s\n", IPN[k], k, MAXPM[k], IPUA[k]
  printf "LOGINT\t%d\n", LOGINT
  for (k in LST) printf "LST\t%d\t%s\n", LST[k], k
  for (k in LOGIN) {
    printf "LOGIN\t%d\t%s\t%s\n", LOGIN[k], k, LUA[k]
    if (v4(k)) { R = r16(k); RL[R] += LOGIN[k]; RLN[R]++; if (k in SAFE) RSAFE[R] = 1 }
  }
  for (k in RL) printf "RLOGIN\t%d\t%s\t%d\n", RL[k], k, RLN[k]
  for (k in XML) printf "XML\t%d\t%s\n", XML[k], k
  for (k in BOT) printf "BOT\t%d\t%s\t%d\n", BOT[k], k, BOTD[k]
  for (k in TOOL) printf "TOOL\t%d\t%s\n", TOOL[k], k
  printf "TRAP\t%d\n", TRAPN
  for (k in CRAWL) {
    printf "CRAWL\t%d\t%s\t%s\n", CRAWL[k], k, CUA[k]
    if (v4(k) && tolower(CUA[k]) !~ /bot|crawl|spider|slurp/) { R = r16(k); RC[R] += CRAWL[k]; RCN[R]++; if (k in SAFE) RSAFE[R] = 1 }
  }
  for (k in RC) printf "RCRAWL\t%d\t%s\t%d\n", RC[k], k, RCN[k]
  printf "P404\t%d\t%d\n", P404, (P404 ? int(P404SZ / P404) : 0)
  for (k in PROBE) printf "PROBE\t%d\t%s\t%s\n", PROBE[k], k, PUA[k]
  for (k in REFS) printf "REFS\t%d\t%s\t%s\n", REFS[k], k, IPUA[k]
  printf "CRON\t%d\t%d\n", CRONWP, CRONSYS

  # ---- block candidates (never: private, allow-listed, or IPs that logged in) ----
  for (k in IPN) {
    if (private(k) || (k in ALLOWED) || (k in SAFE)) continue
    why = ""
    if (LOGIN[k] >= 10) why = why sprintf("; wp-login brute force (%d POSTs)", LOGIN[k])
    if (PROBE[k] >= 10) why = why sprintf("; vulnerability scanner (%d probes)", PROBE[k])
    if (XML[k] >= 20)   why = why sprintf("; xmlrpc abuse (%d POSTs)", XML[k])
    if (REFS[k] >= 50)  why = why sprintf("; referrer spam (%d hits)", REFS[k])
    if (MAXPM[k] >= 40 && !goodbot(IPUA[k])) {
      why = why sprintf("; flood (%d req/min)", MAXPM[k])
      printf "FLOOD\t%d\t%s\t%d\t%s\n", IPN[k], k, MAXPM[k], IPUA[k]
    }
    if (why != "") printf "BLOCK\t%s\t%s\n", k, substr(why, 3)
  }
  for (k in RL) if (RL[k] >= 100 && RLN[k] >= 10 && !(k in RSAFE))
    printf "BLOCK\t%s\tREVIEW range: distributed wp-login brute force (%d POSTs from %d IPs)\n", k, RL[k], RLN[k]
  for (k in RC) if (RC[k] >= 100 && RCN[k] >= 20 && !(k in RSAFE))
    printf "BLOCK\t%s\tREVIEW range: distributed scraper on calendar/shop URLs (%d requests from %d IPs)\n", k, RC[k], RCN[k]
}
AWK
)

traffic_files() {
  if [ "${#LOG_FILES[@]}" -gt 0 ]; then printf '%s\n' "${LOG_FILES[@]}"; return; fi
  local f
  for f in "$H"/access-logs/*; do [ -f "$f" ] && [ -r "$f" ] && printf '%s\n' "$f"; done
  find "$H/logs" -maxdepth 1 -type f -name '*.gz' -newermt "$(date -d "-$LOG_DAYS days" '+%F %T')" 2>/dev/null
}
traffic_stream() {
  local f
  while IFS= read -r f; do
    printf '##CPLT-FILE %s\n' "$f"
    case "$f" in *.gz) gzip -dc -- "$f" 2>/dev/null ;; *) cat -- "$f" 2>/dev/null ;; esac
  done
}
TTMP=""
tsel() { awk -F'\t' -v k="$1" '$1==k' "$TTMP" | cut -f2- | sort -t$'\t' -k1,1nr; }   # records for TAG, biggest first
tval() { awk -F'\t' -v k="$1" -v c="$2" '$1==k {print $c; exit}' "$TTMP"; }

cmd_traffic() {
  local files=() f cutoff=0 total dyn first last n ips okn x y z
  [ "$IN_REVIEW" -eq 1 ] || say "cPanel Load Toolkit v$CPLT_VERSION - traffic  account=$(id -un) days=$LOG_DAYS"
  while IFS= read -r f; do [ -n "$f" ] && files+=("$f"); done <<< "$(traffic_files | grep -vE '(ftp|bytes)_log')"
  section "Log files"
  [ "${#files[@]}" -eq 0 ] && { say "  no access logs found in ~/access-logs or ~/logs (use --log FILE)"; return 1; }
  printf '  %s\n' "${files[@]}" | sed "s#$H/##"
  [ "${#LOG_FILES[@]}" -eq 0 ] && cutoff="$(date -d "-$LOG_DAYS days" +%s)"
  TTMP="$(mktemp)" || return 1
  printf '%s\n' "${files[@]}" | traffic_stream |
    awk -v CUTOFF="$cutoff" -v GAPMIN=15 -v BADBOTS="$BAD_BOTS" -v TOOLS="$SCAN_TOOLS" -v TRAPQS="$TRAP_QS" \
        -v ALLOW="${CPLT_ALLOW:-} $(server_ips)" "$TRAFFIC_AWK" > "$TTMP"
  BLOCKN="$(awk -F'\t' '$1=="BLOCK"' "$TTMP" | wc -l)"

  total="$(tval TOT 2)"; dyn="$(tval TOT 3)"; first="$(tval TOT 4)"; last="$(tval TOT 5)"
  [ "${total:-0}" -gt 0 ] || { say "  no requests in the selected period"; rm -f "$TTMP"; return 0; }

  section "Overview"
  say "  period:   $(fmt_ts "$first") -> $(fmt_ts "$last") (log time)"
  say "  requests: $total total, $dyn run PHP or other dynamic code ($(pct "$dyn" "$total")%), the rest are static files"
  say "  busiest hours:"
  tsel HOUR | head -5 | while IFS=$'\t' read -r n x; do printf '    %-17s %6d requests\n' "$(fmt_ts $((x*3600)))" "$n"; done

  section "Most requested dynamic URLs (query strings removed, dates/pages grouped)"
  tsel URL | head -15 | while IFS=$'\t' read -r n x; do printf '  %7d  %s\n' "$n" "$x"; done

  section "Top client IPs (max = highest requests in one minute)"
  tsel IP | head -15 | while IFS=$'\t' read -r n x y z; do printf '  %7d  %-39s max %3d/min  %.70s\n' "$n" "$x" "$y" "$z"; done

  cat_section t_login "wp-login.php brute force"
  n="$(tval LOGINT 2)"; ips="$(tsel LOGIN | wc -l)"; okn="$(tsel LST | awk -F'\t' '$2=="200"{print $1}')"
  say "  $n POST /wp-login.php from $ips IPs; status: $(tsel LST | awk -F'\t' '{printf "%s=%s ", $2, $1}')"
  if [ "${n:-0}" -ge 50 ] && [ "$(pct "${okn:-0}" "$n")" -ge 80 ]; then
    hit "brute force is NOT being blocked: $(pct "${okn:-0}" "$n")% of $n login attempts were fully processed (HTTP 200)"
  fi
  say "  top ranges (/16):"
  tsel RLOGIN | head -8 | while IFS=$'\t' read -r n x y; do printf '    %6d attempts  %-18s %d IPs\n' "$n" "$x" "$y"; done
  say "  top IPs:"
  tsel LOGIN | head -10 | while IFS=$'\t' read -r n x y; do printf '    %6d  %-39s %.60s\n' "$n" "$x" "$y"; done

  cat_section t_xml "xmlrpc.php POSTs"
  n="$(tsel XML | awk -F'\t' '{s+=$1} END {print s+0}')"
  say "  $n POSTs from $(tsel XML | wc -l) IPs"
  [ "$n" -ge 50 ] && hit "$n POSTs to xmlrpc.php: each one runs WordPress (password guessing or pingback abuse)"
  tsel XML | head -5 | while IFS=$'\t' read -r n x; do printf '    %6d  %s\n' "$n" "$x"; done

  cat_section t_bots "Aggressive SEO / scraper bots"
  tsel BOT | head -15 | while IFS=$'\t' read -r n x y; do printf '  %7d  %-24s (%d dynamic)\n' "$n" "$x" "$y"; done
  n="$(tsel BOT | awk -F'\t' '{s+=$3} END {print s+0}')"
  [ "$n" -ge 100 ] && hit "$n dynamic page requests from SEO/scraper bots that bring no visitors"

  cat_section t_trap "Crawl traps: calendar / shop filter URLs (each one is an uncached page)"
  n="$(tval TRAP 2)"
  say "  $n requests ($(pct "${n:-0}" "$dyn")% of dynamic traffic)"
  [ "${n:-0}" -ge 300 ] && [ "$(pct "$n" "$dyn")" -ge 20 ] && hit "crawlers are looping through calendar/filter URLs: $n requests"
  say "  top IPs:"
  tsel CRAWL | head -10 | while IFS=$'\t' read -r n x y; do printf '    %6d  %-39s %.60s\n' "$n" "$x" "$y"; done
  say "  distributed ranges (many IPs, few requests each, browser-like user agent):"
  tsel RCRAWL | head -8 | while IFS=$'\t' read -r n x y; do printf '    %6d requests  %-18s %d IPs\n' "$n" "$x" "$y"; done

  cat_section t_scan "Vulnerability scanners (probes for .env, .git, backups, configs)"
  x="$(tval P404 2)"; y="$(tval P404 3)"
  say "  ${x:-0} probes answered 404, average 404 size ${y:-0} bytes"
  [ "${x:-0}" -ge 20 ] && [ "${y:-0}" -ge 10000 ] && hit "404 pages are rendered by WordPress (${y} bytes each): every probe runs PHP"
  tsel PROBE | awk -F'\t' '$1>=5' | head -10 | while IFS=$'\t' read -r n x y; do printf '    %6d  %-39s %.60s\n' "$n" "$x" "$y"; done

  cat_section t_flood "Floods and referrer spam (IPs that logged in to WordPress are not counted)"
  # here-strings (not pipes) so hit() counts in this shell
  while IFS=$'\t' read -r n x y z; do
    [ -n "$n" ] || continue
    hit "$(printf '%3d req/min from %s (%d requests in total) %.60s' "$y" "$x" "$n" "$z")"
  done <<< "$(tsel FLOOD | head -10)"
  while IFS=$'\t' read -r n x y; do
    [ -n "$n" ] || continue
    hit "referrer spam: $x sent $n homepage requests with fake referrers ($y)"
  done <<< "$(tsel REFS | awk -F'\t' '$1>=20' | head -5)"

  section "Empty user agents and scripting tools"
  tsel TOOL | head -10 | while IFS=$'\t' read -r n x; do printf '  %7d  %s\n' "$n" "$x"; done

  cat_section t_cron "WP-Cron"
  x="$(tval CRON 2)"; y="$(tval CRON 3)"
  say "  wp-cron.php: $y from a system cron/monitor, $x started by WordPress itself"
  if [ "${x:-0}" -gt 0 ] && [ "${y:-0}" -gt 0 ]; then
    hit "WP-Cron runs twice (system cron AND WordPress page loads): set DISABLE_WP_CRON and keep one locked cron ('harden')"
  fi

  cat_section t_gap "Log gaps of 15+ minutes on busy sites (site down? compare with 'server': OOM / max_children)"
  while IFS=$'\t' read -r x y z; do
    [ -n "$x" ] || continue
    hit "$(fmt_ts "$y") -> $(fmt_ts "$z") ($(( (z - y) / 60 )) min) $(rel "$x")"
  done <<< "$(awk -F'\t' '$1=="GAP"' "$TTMP" | cut -f2- | sort -t$'\t' -k2,2n)"

  CUR_CAT=""
  section "Block candidates (CSF/Imunify format - review before blocking)"
  say "  Excluded automatically: private IPs, this server, CPLT_ALLOW, and any IP that logged in to WordPress."
  awk -F'\t' '$1=="BLOCK" {printf "  BLOCK %s # cplt %s\n", $2, $3}' "$TTMP" | sort -t'(' -k2,2nr | head -300
  rm -f "$TTMP"
  finish
  return 0
}

# ---------------------------------------------------------------------------
# harden - stop the load that traffic/wp find (DRY-RUN unless --apply)
# ---------------------------------------------------------------------------
strip_block() { # print file without our marked block
  awk -v b="$HARDEN_BEGIN" -v e="$HARDEN_END" 'index($0, b) == 1 {s = 1} !s {print} s && index($0, e) == 1 {s = 0}' "$1"
}
has_block() { [ -f "$1" ] && grep -qF "$HARDEN_BEGIN" "$1"; }
backup_once() { # keep the first original of every file we touch today
  local f="$1" dest; [ -e "$f" ] || return 0
  dest="$HBAK/$(rel "$f")"; [ -e "$dest" ] && return 0
  mkdir -p "$(dirname "$dest")" && chmod 700 "$HBAK" && cp -p "$f" "$dest"
}
# write_block FILE top|bottom TEXT : replace our block (idempotent), keep perms/owner
write_block() {
  local f="$1" pos="$2" blk="$3" tmp
  tmp="$(mktemp)" || return 1
  if [ "$pos" = top ]; then
    { printf '%s\n' "$blk"; [ -f "$f" ] && strip_block "$f"; } > "$tmp"
  else
    { [ -f "$f" ] && strip_block "$f"; printf '%s\n' "$blk"; } > "$tmp"
  fi
  if [ -f "$f" ] && cmp -s "$tmp" "$f"; then rm -f "$tmp"; return 0; fi
  backup_once "$f"
  # remember files we create, so --undo can delete them again instead of leaving them empty
  [ -f "$f" ] || { : > "$f" && chmod 644 "$f" && state_add "created $f"; }
  cat "$tmp" > "$f"; rm -f "$tmp"
}
remove_block() { # FILE
  local f="$1" tmp; has_block "$f" || return 0
  tmp="$(mktemp)" || return 1
  strip_block "$f" > "$tmp"; backup_once "$f"; cat "$tmp" > "$f"; rm -f "$tmp"
}
state_add() { grep -qxF "$1" "$HSTATE" 2>/dev/null || printf '%s\n' "$1" >> "$HSTATE"; }

htaccess_rules() {
  local bots="$BAD_BOTS"; [ "$BLOCK_AI" -eq 1 ] && bots="$bots|$AI_BOTS"
  cat <<EOF
$HARDEN_BEGIN (cPanel Load Toolkit $CPLT_VERSION; remove with: cplt-account.sh harden --undo --apply)
<IfModule mod_rewrite.c>
RewriteEngine On
# SEO/scraper bots that use CPU and bring no visitors (search engines are not listed)
RewriteCond %{HTTP_USER_AGENT} ($bots) [NC]
RewriteRule .* - [F,L]
# Scanner tools and empty user agents (GET/HEAD only, so payment webhooks still work)
RewriteCond %{HTTP_USER_AGENT} ^-?$ [OR]
RewriteCond %{HTTP_USER_AGENT} ($SCAN_TOOLS) [NC]
RewriteCond %{REQUEST_METHOD} ^(GET|HEAD)$
RewriteRule .* - [F,L]
# Crawlers on endless calendar / shop-filter URLs (every combination is an uncached page)
RewriteCond %{HTTP_USER_AGENT} (bot|crawl|spider|slurp|externalhit|externalagent) [NC]
RewriteCond %{QUERY_STRING} (^|&)($TRAP_QS)= [NC]
RewriteRule .* - [F,L]
RewriteCond %{HTTP_USER_AGENT} (bot|crawl|spider|slurp) [NC]
RewriteRule (^|/)events/photo/ - [F,L]
# Probes for config/backup files that do not exist: cheap static 404 instead of a WordPress page
RewriteCond %{REQUEST_FILENAME} !-f
RewriteRule \.(ya?ml|zip|rar|7z|tar|tgz|sql|bak|old|orig|save|swp|lock|env|log|ini|conf|config|dist|map)$ - [R=404,L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteRule (^|/)(secrets|credentials|config|appsettings|composer|package|package-lock|auth|firebase|sftp-config)\.json$ - [R=404,L]
RewriteRule (^|/)\.(git|svn|hg|aws|ssh|vscode|idea|DS_Store|env[^/]*)(/|$) - [R=404,L]
EOF
  if [ "$LOGIN_FILTER" -eq 1 ]; then cat <<'EOF'
# wp-login.php POSTs must come from this site's own login page (stops most brute-force bots)
RewriteCond %{REQUEST_METHOD} POST
RewriteCond %{HTTP_HOST}@@%{HTTP_REFERER} !^([^@]*)@@https?://\1/ [NC]
RewriteRule (^|/)wp-login\.php$ - [F,L]
EOF
  fi
  cat <<'EOF'
</IfModule>
# Sensitive files that exist on disk
<FilesMatch "\.(sql|bak|old|orig|save|swp|log|ini|env|lock|dist)$|^(composer\.(json|lock)|package(-lock)?\.json|wp-config\.php\..+|error_log|debug\.log|readme\.html|license\.txt)$">
  Require all denied
</FilesMatch>
EOF
  if [ "$1" = xmlrpc ]; then cat <<'EOF'
# xmlrpc.php: brute-force amplifier and pingback abuse (re-run harden with --keep-xmlrpc for Jetpack / WordPress apps)
<Files xmlrpc.php>
  Require all denied
</Files>
EOF
  fi
  printf '%s\n' "$HARDEN_END"
}
uploads_rules() {
  cat <<EOF
$HARDEN_BEGIN (cPanel Load Toolkit: no PHP execution in uploads)
<FilesMatch "\.(php[0-9]?|phtml|phar|pht|phps)$">
  Require all denied
</FilesMatch>
$HARDEN_END
EOF
}
robots_rules() {
  local b bots="$BAD_BOTS"; [ "$BLOCK_AI" -eq 1 ] && bots="$bots|$AI_BOTS"
  printf '%s\n' "$HARDEN_BEGIN (cPanel Load Toolkit)"
  for b in ${bots//|/ }; do printf 'User-agent: %s\nDisallow: /\n\n' "$b"; done
  printf 'User-agent: *\n'
  printf 'Disallow: /*?*%s\n' 'ical=' 'outlook-ical=' 'tribe-bar-date=' 'eventDisplay=past' 'add-to-cart=' 'remove_item=' 'add_to_wishlist=' 'yith-woocompare' 'orderby=' 'filter_'
  printf 'Disallow: /events/photo/\n'
  printf '%s\n' "$HARDEN_END"
}
robots_muplugin() {
  cat <<EOF
<?php
/*
 * Plugin Name: cPLT robots.txt rules
 * Description: Added by cPanel Load Toolkit 'harden'. Keeps bad bots out of crawl traps. Remove with: cplt-account.sh harden --undo --apply
 */
add_filter( 'robots_txt', function ( \$output ) {
	return \$output . "\n" . <<<'CPLT'
$(robots_rules)
CPLT;
}, 99 );
EOF
}

# returns 0 if the site answers HTTP 500 (used to roll back a bad .htaccess)
site_url() { # WordPress home URL, else the first domain cPanel serves from this folder
  local d="$1" u=""
  is_wp "$d" && have wp && u="$(wpc "$d" option get home)"
  [ -z "$u" ] && [ -n "${DOMAIN_OF[$d]:-}" ] && u="https://${DOMAIN_OF[$d]}"
  printf '%s' "$u"
}
http_code() { have curl || { echo 000; return; }; curl -sk -o /dev/null -w '%{http_code}' --max-time 20 "$1/"; }

harden_htaccess() {
  local d="$1" f="$1/.htaccess" url before after mode=xmlrpc
  if [ "$KEEP_XMLRPC" -eq 1 ] || [ -d "$d/wp-content/plugins/jetpack" ]; then
    mode=keep; [ "$KEEP_XMLRPC" -eq 1 ] || info "Jetpack found: xmlrpc.php left open"
  fi
  if [ "$APPLY" -eq 0 ]; then
    if has_block "$f"; then say "  [dry-run] would update the cplt-harden block in $(rel "$f")"
    else say "  [dry-run] would add bot/scanner/probe rules at the top of $(rel "$f")"; fi
    return 0
  fi
  url="$(site_url "$d")"; [ -n "$url" ] && before="$(http_code "$url")"
  write_block "$f" top "$(htaccess_rules "$mode")" && say "  [+] rules written to $(rel "$f")"
  if [ -n "$url" ]; then
    after="$(http_code "$url")"
    if [ "$after" = 500 ] && [ "${before:-}" != 500 ]; then
      remove_block "$f"; hit "$url returned HTTP 500 after the change - rules removed again (server does not support them)"
    else ok "$url answers HTTP $after"; fi
  fi
}

harden_cron() { # WordPress docroot
  local d="$1" wpbin flock_bin dis host line lock
  have wp || { info "wp-cli not found: WP-Cron left alone"; return 0; }
  wpbin="$(command -v wp)"; flock_bin="$(command -v flock || true)"
  dis="$(wpc "$d" config get DISABLE_WP_CRON)"
  host="$(wpc "$d" option get home | sed -E 's#^https?://##; s#/.*##')"
  if crontab -l 2>/dev/null | grep -E 'wp-cron\.php|cron event run' | grep -qF -e "$d" -e "${host:-@@none@@}"; then
    case "$dis" in
      1|true) ok "WP-Cron is disabled and a system cron runs it"
              crontab -l 2>/dev/null | grep -E 'wp-cron\.php|cron event run' | grep -F -e "$d" -e "${host:-@@none@@}" | grep -qv flock &&
                info "tip: wrap the cron command in 'flock -n LOCKFILE' so runs never overlap";;
      *) act "set DISABLE_WP_CRON (a system cron already runs wp-cron; page loads start it a second time)" \
             harden_disable_wpcron "$d";;
    esac
    return 0
  fi
  lock="$H/.cplt-wpcron-$(printf '%s' "$d" | md5sum | cut -c1-8).lock"
  local prefix=""
  [ -n "$flock_bin" ] && prefix="$flock_bin -n '$lock' "
  line="*/5 * * * * ${prefix}'$wpbin' --path='$d' cron event run --due-now --quiet >/dev/null 2>&1 # cplt-harden"
  act "add a single locked system cron for WP-Cron every 5 min and set DISABLE_WP_CRON" \
      harden_add_cron "$d" "$line"
}
harden_disable_wpcron() {
  backup_once "$1/wp-config.php"
  wpc "$1" config set DISABLE_WP_CRON true --raw --type=constant >/dev/null && state_add "wpcron $1"
}
harden_add_cron() {
  mkdir -p "$HBAK" && chmod 700 "$HBAK"
  [ -f "$HBAK/crontab.txt" ] || crontab -l > "$HBAK/crontab.txt" 2>/dev/null
  { crontab -l 2>/dev/null; printf '%s\n' "$2"; } | crontab - && harden_disable_wpcron "$1"
}

harden_robots() {
  local d="$1"
  if [ -f "$d/robots.txt" ]; then
    act "add bot and crawl-trap rules to $(rel "$d")/robots.txt" write_block "$d/robots.txt" bottom "$(robots_rules)"
  elif is_wp "$d" && [ -d "$d/wp-content" ]; then
    # WordPress serves a virtual robots.txt (with the sitemap); extend it instead of replacing it
    act "add robots.txt rules via mu-plugin $(rel "$d")/wp-content/mu-plugins/cplt-robots.php" \
        harden_write_muplugin "$d"
  else
    act "create $(rel "$d")/robots.txt with bot and crawl-trap rules" write_block "$d/robots.txt" bottom "$(robots_rules)"
  fi
}
harden_write_muplugin() {
  mkdir -p "$1/wp-content/mu-plugins" && robots_muplugin > "$1/wp-content/mu-plugins/cplt-robots.php" &&
    chmod 644 "$1/wp-content/mu-plugins/cplt-robots.php"
}

# --undo removes our own changes and those of cpanel-malware-toolkit 1.1.0
# ("cpmt-harden"), whose harden command moved to this toolkit.
harden_undo() {
  local d f tag st saved_b="$HARDEN_BEGIN" saved_e="$HARDEN_END"
  for tag in cplt cpmt; do
    HARDEN_BEGIN="# BEGIN $tag-harden"; HARDEN_END="# END $tag-harden"; st="$H/.$tag-harden-state"
    for d in "${DOCROOTS[@]}"; do
      for f in "$d/.htaccess" "$d/wp-content/uploads/.htaccess" "$d/robots.txt"; do
        has_block "$f" && act "remove $tag-harden block from $(rel "$f")" remove_block "$f"
      done
      f="$d/wp-content/mu-plugins/$tag-robots.php"
      [ -f "$f" ] && act "move $(rel "$f") to $(rel "$HBAK")" bash -c "mkdir -p '$HBAK' && chmod 700 '$HBAK' && mv -f '$f' '$HBAK/$tag-robots.php.removed'"
    done
    if crontab -l 2>/dev/null | grep -q "# $tag-harden\$"; then
      act "remove the $tag-harden WP-Cron line from crontab" bash -c "crontab -l | grep -v '# $tag-harden\$' | crontab -"
    fi
    if [ -f "$st" ]; then
      while read -r f d; do
        [ "$f" = wpcron ] && [ -d "$d" ] && act "remove DISABLE_WP_CRON from $(rel "$d")/wp-config.php" \
          bash -c "cd '$d' && wp config delete DISABLE_WP_CRON --skip-plugins --skip-themes >/dev/null 2>&1"
        # a file harden created that holds nothing but our block: delete it
        if [ "$f" = created ] && [ -f "$d" ] && [ -z "$(strip_block "$d" | tr -d '[:space:]')" ]; then
          act "delete $(rel "$d") (created by harden)" rm -f "$d"
        fi
      done < "$st"
      act "forget $tag-harden state" rm -f "$st"
    fi
  done
  HARDEN_BEGIN="$saved_b"; HARDEN_END="$saved_e"
}

cmd_harden() {
  say "cPanel Load Toolkit v$CPLT_VERSION - harden ($([ "$APPLY" -eq 1 ] && echo APPLY || echo DRY-RUN)$([ "$UNDO" -eq 1 ] && echo ', UNDO'))"
  say "account=$(id -un) backups=$(rel "$HBAK")"
  [ "${#DOCROOTS[@]}" -eq 0 ] && { say "  no document roots found"; return 1; }
  if [ "$UNDO" -eq 1 ]; then section "Undo"; harden_undo; return 0; fi
  local d
  for d in "${DOCROOTS[@]}"; do
    section "$(rel "$d")"
    grep -qsF "# BEGIN cpmt-harden" "$d/.htaccess" && info "old cpanel-malware-toolkit rules (cpmt-harden) found: run 'harden --undo --apply' first to remove them"
    harden_htaccess "$d"
    if is_wp "$d" && [ -d "$d/wp-content/uploads" ]; then
      act "block PHP execution in $(rel "$d")/wp-content/uploads" write_block "$d/wp-content/uploads/.htaccess" bottom "$(uploads_rules)"
    fi
    harden_robots "$d"
    if is_wp "$d" && [ "$NO_CRON" -eq 0 ]; then harden_cron "$d"; fi
    if is_wp "$d" && [ "$WP_CLEANUP" -eq 1 ]; then
      if have wp; then act "delete expired transients in $(rel "$d")" wpc "$d" transient delete --expired
      else info "wp-cli not found: transients left alone"; fi
    fi
  done
  section "Not changed here (server level, root)"
  say "  * Brute-force protection: cPHulk / CSF LFD / Imunify360 for wp-login.php and xmlrpc.php"
  say "  * PHP-FPM: 'cplt-account.sh server' (as root) shows whether pm.max_children fits the RAM"
  say "  * Blocking IPs and distributed ranges: cplt-root.sh --block-ips FILE (review the list first)"
  [ "$APPLY" -eq 0 ] && { say; say "Dry-run only. Re-run with --apply. Everything can be reverted with: harden --undo --apply"; }
  CUR_CAT=""
  [ "$FINDINGS" -gt 0 ] && { section "SUMMARY"; say "  problems during harden: $FINDINGS (see [!] lines)"; }
  return 0
}

# ---------------------------------------------------------------------------
# server - server-level reasons for high load (read-only; root sees everything)
# ---------------------------------------------------------------------------
meminfo_kb() { awk -v k="$1:" '$1==k {print $2; exit}' "$PROC/meminfo" 2>/dev/null; }
cpu_count()  { [ -n "${CPLT_NPROC:-}" ] && { echo "$CPLT_NPROC"; return; }; nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1; }

# PHP-FPM pool files -> "pool<TAB>user<TAB>pm<TAB>max_children<TAB>file"
fpm_pools() {
  local f files=()
  for f in $FPM_CONF_GLOB; do [ -f "$f" ] && files+=("$f"); done
  [ "${#files[@]}" -eq 0 ] && return 0
  awk '
    function out() { if (pool != "") printf "%s\t%s\t%s\t%s\t%s\n", pool, user, pm, mc, file; pool = "" }
    function val(   v) { v = $0; sub(/^[^=]*=[ \t]*/, "", v); gsub(/[ \t"\r]+$/, "", v); gsub(/^"/, "", v); return v }
    FNR == 1 { out() }
    /^[ \t]*[;#]/ { next }
    /^[ \t]*\[[^]]+\][ \t]*$/ { out(); pool = $0; gsub(/^[ \t]*\[|\][ \t]*$/, "", pool); user = "-"; pm = "-"; mc = 0; file = FILENAME; next }
    /^[ \t]*user[ \t]*=/            { user = val() }
    /^[ \t]*pm[ \t]*=/              { pm = val() }
    /^[ \t]*pm\.max_children[ \t]*=/ { mc = val() + 0 }
    END { out() }' "${files[@]}"
}

cmd_server() {
  local mt ma st sf cpus l1 l5 l15 avg n x y z f total budget need since cnt
  say "cPanel Load Toolkit v$CPLT_VERSION - server  host=$(hostname 2>/dev/null) date=$(date '+%F %T %Z') days=$LOG_DAYS"
  [ "$(id -u)" -eq 0 ] || info "not root: PHP-FPM logs, the kernel log and other accounts may be hidden (run as root for the full picture)"

  cat_section s_load "Load and memory"
  cpus="$(cpu_count)"
  read -r l1 l5 l15 x 2>/dev/null < "$PROC/loadavg" || l1=""
  if [ -n "$l1" ]; then
    say "  load average: $l1 $l5 $l15 on $cpus CPU cores"
    awk -v l="$l5" -v c="$cpus" 'BEGIN { exit !(l >= 2 * c) }' && hit "5-minute load $l5 is more than twice the $cpus CPU cores"
  fi
  mt="$(meminfo_kb MemTotal)"; ma="$(meminfo_kb MemAvailable)"; st="$(meminfo_kb SwapTotal)"; sf="$(meminfo_kb SwapFree)"
  if isnum "${mt:-}" && [ "$mt" -gt 0 ]; then
    say "  memory: $(human_kb "$mt") total, $(human_kb "${ma:-0}") available ($(pct "${ma:-0}" "$mt")%)"
    CUR_CAT=s_mem
    [ "$(pct "${ma:-0}" "$mt")" -lt 10 ] && hit "only $(pct "${ma:-0}" "$mt")% of the memory is available"
    if isnum "${st:-}" && [ "$st" -gt 0 ]; then
      say "  swap: $(human_kb $((st - ${sf:-0}))) used of $(human_kb "$st")"
      [ "$(pct $((st - ${sf:-0})) "$st")" -ge 50 ] && hit "$(pct $((st - ${sf:-0})) "$st")% of swap is in use: the server is short of RAM"
    fi
  fi

  CUR_CAT=""
  section "Top users by CPU and memory (current processes)"
  x="$(ps -eo user:32=,pcpu=,rss=,args= 2>/dev/null | awk '
        NF >= 3 { u = $1; c[u] += $2; r[u] += $3; n[u]++
                  if ($0 ~ /php-fpm: pool|lsphp|php-cgi/) p[u]++ }
        END { for (u in c) printf "%.1f\t%s\t%d\t%d\t%d\n", c[u], u, r[u], n[u], p[u] }' | sort -t$'\t' -k1,1nr | head -12)"
  if [ -n "$x" ]; then
    printf '  %7s  %-20s %10s %6s %5s\n' CPU% USER RSS PROCS PHP
    while IFS=$'\t' read -r n y z f cnt; do
      [ -n "$y" ] || continue
      printf '  %7s  %-20s %10s %6s %5s\n' "$n" "$y" "$(human_kb "$z")" "$f" "$cnt"
    done <<< "$x"
  else info "process list not available"; fi

  cat_section s_fpm "PHP-FPM: pm.max_children against the RAM"
  local pools; pools="$(fpm_pools)"
  if [ -z "$pools" ]; then
    info "no PHP-FPM pool files found ($FPM_CONF_GLOB)"
  else
    n="$(printf '%s\n' "$pools" | sed '/^$/d' | wc -l)"
    total="$(printf '%s\n' "$pools" | awk -F'\t' '{s += $4} END {print s+0}')"
    # average RSS of running PHP-FPM workers (KB); 80 MB when none are running
    avg="$(ps -eo rss=,args= 2>/dev/null | awk '/php-fpm: pool/ {s += $1; n++} END {print (n ? int(s/n) : 0)}')"
    if ! isnum "${avg:-}" || [ "$avg" -eq 0 ]; then avg=81920; say "  no running PHP-FPM workers: assuming 80 MB per worker"
    else say "  average PHP-FPM worker: $(human_kb "$avg")"; fi
    say "  $n pools, pm.max_children adds up to $total workers"
    if isnum "${mt:-}" && [ "$mt" -gt 0 ]; then
      budget=$(( mt * PHP_RAM_PCT / 100 )); need=$(( total * avg ))
      say "  worst case: $total x $(human_kb "$avg") = $(human_kb "$need"); PHP budget ($PHP_RAM_PCT% of RAM) = $(human_kb "$budget")"
      if [ "$need" -gt "$budget" ]; then
        hit "PHP-FPM may use $(human_kb "$need"), more than the $(human_kb "$budget") PHP budget: keep the total under about $(( budget / avg )) workers"
      else ok "pm.max_children fits the RAM"; fi
    fi
    say "  largest pools:"
    printf '%s\n' "$pools" | sort -t$'\t' -k4,4nr | head -15 |
      awk -F'\t' 'NF {printf "    %-40s user=%-16s pm=%-9s max_children=%s\n", $1, $2, $3, $4}'
  fi

  cat_section s_maxch "Pools that reached pm.max_children (last $LOG_DAYS days)"
  since="$(date -d "-$LOG_DAYS days" +%Y%m%d)"
  x=""
  for f in $FPM_LOG_GLOB; do
    [ -r "$f" ] || continue
    x="$x$(awk -v s="$since" '
      BEGIN { split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", m, " "); for (i = 1; i <= 12; i++) M[m[i]] = sprintf("%02d", i) }
      /reached pm\.max_children/ && match($0, /\[pool [^]]+\]/) {
        pool = substr($0, RSTART + 6, RLENGTH - 7)
        split(substr($0, 2, 11), d, "-"); day = d[3] M[d[2]] d[1]
        if (day >= s) { c[pool]++; last[pool] = substr($0, 2, 20) }
      }
      END { for (p in c) printf "%d\t%s\t%s\n", c[p], p, last[p] }' "$f" 2>/dev/null)"$'\n'
  done
  cnt=0
  while IFS=$'\t' read -r n y z; do
    [ -n "$y" ] || continue; cnt=$((cnt+1))
    hit "pool $y reached max_children $n times (last: $z)"
  done <<< "$(printf '%s' "$x" | sed '/^$/d' | sort -t$'\t' -k1,1nr | head -15)"
  [ "$cnt" -eq 0 ] && ok "no 'reached pm.max_children' warnings found"

  cat_section s_oom "Out-of-memory kills (kernel log)"
  x="$(dmesg -T 2>/dev/null)" || x=""
  [ -z "$x" ] && have journalctl && x="$(journalctl -k --no-pager -q --since "-${LOG_DAYS} days" 2>/dev/null)"
  if [ -z "$x" ]; then info "kernel log not readable (needs root)"; else
    x="$(printf '%s\n' "$x" | grep -E '[Kk]illed process|[Oo]ut of memory')"
    cnt="$(printf '%s\n' "$x" | grep -cE '[Kk]illed process')"
    if [ "$cnt" -gt 0 ]; then
      hit "$cnt processes were killed by the OOM killer"
      say "  killed, by program:"
      printf '%s\n' "$x" | sed -nE 's/.*[Kk]illed process [0-9]+ \(([^)]+)\).*/\1/p' | sort | uniq -c | sort -rn | head -8 | sed 's/^/    /'
      say "  most recent:"
      printf '%s\n' "$x" | grep -E '[Kk]illed process' | tail -5 | cut -c1-160 | sed 's/^/    /'
    else ok "no OOM kills in the kernel log"; fi
  fi

  cat_section s_mysql "MySQL queries running 30s+"
  if have mysqladmin; then
    x="$(mysqladmin --connect-timeout=5 processlist 2>/dev/null | awk -F'|' 'NF > 8 {
          gsub(/^ +| +$/, "", $3); gsub(/^ +| +$/, "", $5); gsub(/^ +| +$/, "", $6); gsub(/^ +| +$/, "", $7)
          if ($6 != "Sleep" && $6 != "Daemon" && $7 ~ /^[0-9]+$/ && $7 >= 30) printf "%s\t%s\t%s\t%.80s\n", $7, $3, $5, $9 }' | sort -t$'\t' -k1,1nr)"
    cnt=0
    while IFS=$'\t' read -r n y z f; do
      [ -n "$n" ] || continue; cnt=$((cnt+1))
      [ "$cnt" -le 10 ] && hit "${n}s user=$y db=$z $f"
    done <<< "$x"
    [ "$cnt" -eq 0 ] && ok "no long-running queries right now"
  else info "mysqladmin not available"; fi

  CUR_CAT=""
  if have lveinfo; then
    section "CloudLinux: accounts that hit their limits (last $LOG_DAYS days)"
    { lveinfo --period "${LOG_DAYS}d" --by-fault any --display-username -l 10 2>/dev/null ||
      lveinfo --period "${LOG_DAYS}d" --display-username -l 10 2>/dev/null; } | head -14 | sed 's/^/  /'
  fi
  finish
  return 0
}

# ---------------------------------------------------------------------------
# review - everything for one account, one summary
# ---------------------------------------------------------------------------
cmd_review() {
  say "cPanel Load Toolkit v$CPLT_VERSION - review  account=$(id -un) days=$LOG_DAYS date=$(date '+%F %T %Z')"
  section "Document roots"; printf '  %s\n' "${DOCROOTS[@]}"
  IN_REVIEW=1
  say; say "######## 1/3 Resource usage"; cmd_usage
  say; say "######## 2/3 WordPress";      cmd_wp
  say; say "######## 3/3 Traffic";        cmd_traffic
  IN_REVIEW=0; CUR_CAT=""
  section "SUMMARY"; say "  findings: $FINDINGS"
  print_advice
  say; say "Next: 'harden' (dry-run) shows the fixes; 'harden --apply' applies them, 'harden --undo --apply' reverts."
  return 0
}

# ---------------------------------------------------------------------------
main() {
  local sub="${1:-}"; shift || true
  while [ $# -gt 0 ]; do
    case "$1" in
      --apply) APPLY=1 ;;
      --days) LOG_DAYS="${2:-}"; shift ;;
      --log) LOG_FILES+=("${2:-}"); shift ;;
      --undo) UNDO=1 ;;
      --login-filter) LOGIN_FILTER=1 ;;
      --keep-xmlrpc) KEEP_XMLRPC=1 ;;
      --no-cron) NO_CRON=1 ;;
      --block-ai-crawlers) BLOCK_AI=1 ;;
      --wp-cleanup) WP_CLEANUP=1 ;;
      -h|--help) usage; exit 0 ;;
      --version) say "$CPLT_VERSION"; exit 0 ;;
      *) say "unknown option: $1"; usage; exit 64 ;;
    esac; shift
  done
  isnum "$LOG_DAYS" || { say "--days needs a number"; exit 64; }
  # as root only: server, or traffic on explicit log files (e.g. /var/log/apache2/domlogs/...)
  if [ "$(id -u)" -eq 0 ] && [ -z "${CPLT_HOME:-}" ] && [ "$sub" != server ] &&
     ! { [ "$sub" = traffic ] && [ "${#LOG_FILES[@]}" -gt 0 ]; } && ! [[ "$sub" =~ ^(|help|-h|--help|--version)$ ]]; then
    say "Run as the cPanel user (or use cplt-root.sh as root)."; exit 64
  fi
  case "$sub" in
    review|usage|wp|harden) discover_docroots ;;
  esac
  case "$sub" in
    review) cmd_review ;; usage) cmd_usage ;; wp) cmd_wp ;;
    traffic) cmd_traffic ;; harden) cmd_harden ;; server) cmd_server ;;
    -h|--help|help|"") usage ;;
    --version) say "$CPLT_VERSION" ;;
    *) say "unknown command: $sub"; usage; exit 64 ;;
  esac
}
main "$@"
