#!/usr/bin/env bash
# shellcheck disable=SC2034  # vars are read inside eval in check()
# Tests for the cPanel Load Toolkit. Builds a fake cPanel home, a synthetic
# access log (documentation IP ranges only: RFC 5737 / RFC 3849) and stub
# commands (wp, uapi, ps, dmesg, csf) so every check runs without a server.
set -uo pipefail
export LC_ALL=C
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ENGINE="$ROOT/bin/cplt-account.sh"
T="$(mktemp -d)"; trap 'chmod -R u+rwX "$T" 2>/dev/null; rm -rf "$T"' EXIT
export CPLT_HOME="$T/home"; H="$CPLT_HOME"; PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "  ok   - $*"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL - $*"; }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }
# Hide real uapi / wp / cPanel tools so only the stubs below are used
PATH="$(echo "$PATH" | tr ':' '\n' | grep -vE 'cpanel' | paste -sd:)"; export PATH
STUB="$T/stub"; mkdir -p "$STUB"

build() {
  rm -rf "$H"; mkdir -p "$H/public_html/wp-content/uploads" "$H/addon.example" "$H/mail"
  echo '<?php echo "site"; ?>' > "$H/public_html/index.php"
  echo '<?php // wp-config fixture' > "$H/public_html/wp-config.php"
  printf '# BEGIN WordPress\nRewriteRule . /index.php [L]\n# END WordPress\n' > "$H/public_html/.htaccess"
  echo 'x' > "$H/addon.example/index.php"
}

# Synthetic access log (documentation IP ranges only). Times are 26/Nov/2026.
make_log() {
  awk 'function ts(s) { return sprintf("[26/Nov/2026:%02d:%02d:%02d +0000]", int(s/3600), int(s%3600/60), s%60) }
       function L(ip, s, req, st, sz, ref, ua) { printf "%s - - %s \"%s HTTP/2\" %s %s \"%s\" \"%s\"\n", ip, ts(s), req, st, sz, ref, ua }
       BEGIN {
         CH = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/157.0.0.0 Safari/537.36"
         s = 3600
         # normal visitors (keeps the log busy: >1 request/minute)
         for (i = 0; i < 600; i++) { s += 5; L("192.0.2." (100 + i % 50), s, "GET /about/", 200, 30000, "-", CH) }
         # distributed wp-login brute force: 30 IPs x 5 attempts in 198.51.0.0/16
         for (i = 1; i <= 30; i++) for (j = 0; j < 5; j++) { s += 1; L("198.51.100." i, s, "POST /wp-login.php", 200, 6451, "-", "Mozilla/5.0") }
         # one IP with 12 attempts
         for (j = 0; j < 12; j++) { s += 2; L("192.0.2.10", s, "POST /wp-login.php", 200, 6451, "-", "Mozilla/5.0") }
         # the real admin: 12 failed tries, one success, then wp-admin
         for (j = 0; j < 12; j++) { s += 2; L("192.0.2.50", s, "POST /wp-login.php", 200, 6451, "https://site.example/wp-login.php", CH) }
         s += 2; L("192.0.2.50", s, "POST /wp-login.php", 302, 0, "https://site.example/wp-login.php", CH)
         s += 2; L("192.0.2.50", s, "GET /wp-admin/index.php", 200, 9000, "-", CH)
         # the admin works fast in wp-admin (sorted lists use orderby=): not a flood, not a crawler
         s += 1; for (j = 0; j < 45; j++) L("192.0.2.50", s, "GET /wp-admin/edit.php?post_type=page&orderby=title", 200, 9000, "-", CH)
         # xmlrpc abuse: 60 POSTs
         for (j = 0; j < 60; j++) { s += 1; L("203.0.113.30", s, "POST //xmlrpc.php", 200, 400, "-", "Mozilla/5.0 (compatible; CMS-Checker/1.0)") }
         # MJ12bot on calendar URLs (400)
         for (j = 0; j < 400; j++) { s += 3; L("203.0.113.20", s, "GET /events/photo/2026-05-1" j % 10 "/page/" j "/?eventDisplay=past&ical=1", 200, 27000, "-", "Mozilla/5.0 (compatible; MJ12bot/v1.4.8; http://mj12bot.com/)") }
         # scanner: 25 probes, WordPress-rendered 404s
         split("/.env /.git/config /secrets.json /website.zip /db.sql /config.yml /backup.tar.gz /phpinfo.php /wp-config.php.bak /docker-compose.yml /.aws/credentials /server-status /debug/ /app.ini /x.bak", P, " ")
         for (j = 1; j <= 25; j++) { s += 1; L("203.0.113.7", s, "GET " P[(j - 1) % 15 + 1], 404, 45800, "-", "-") }
         # flood: 60 homepage hits in one minute
         s = s - s % 60 + 60
         for (j = 0; j < 60; j++) L("192.0.2.99", s + j % 59, "GET /", 200, 44000, "-", CH)
         s += 60
         # duplicate cron
         for (j = 0; j < 5; j++) { s += 60; L("192.0.2.1", s, "GET /wp-cron.php?doing_wp_cron", 200, 0, "-", "Wget/1.21.1"); L("192.0.2.1", s, "POST /wp-cron.php?doing_wp_cron=1", 200, 0, "-", "WordPress/6.8; https://site.example") }
         # 30 minute outage, then traffic again
         s += 1800
         for (i = 0; i < 100; i++) { s += 5; L("192.0.2." (100 + i % 50), s, "GET /contact/", 200, 30000, "-", CH) }
       }'
}

# ---- stub commands ----------------------------------------------------------
stub() { printf '#!/usr/bin/env bash\n%s\n' "$2" > "$STUB/$1"; chmod +x "$STUB/$1"; }
stub uapi 'case "$*" in
  *ResourceUsage*) printf "%s" "{\"result\":{\"data\":[{\"id\":\"lvecpu\",\"description\":\"CPU Usage\",\"usage\":95,\"maximum\":100,\"formatter\":\"percent\"},{\"id\":\"lvememphy\",\"description\":\"Physical Memory Usage\",\"usage\":\"300\",\"maximum\":\"1024\"},{\"id\":\"disk_usage\",\"description\":\"Disk Usage\",\"usage\":5,\"maximum\":10}],\"status\":1}}" ;;
  *) exit 1 ;;
esac'
stub wp 'a="$*"
case "$a" in
  *"db prefix"*) echo wp_ ;;
  *"core version"*) echo 6.8.1 ;;
  *"plugin list"*) printf "woocommerce\nthe-events-calendar\n" ;;
  *"db query"*"SUM(LENGTH(option_value))"*) printf "1250000\t900\n" ;;
  *"db query"*"ORDER BY LENGTH(option_value)"*) printf "rewrite_rules\t600000\nold_plugin_cache\t400000\n" ;;
  *"db query"*"_transient"*) printf "12000\t5000\n" ;;
  *"db query"*"SHOW TABLES"*) echo wp_actionscheduler_actions ;;
  *"db query"*"actionscheduler_actions"*) printf "350\t12\t800000\n" ;;
  *"db query"*"information_schema"*) printf "wp_actionscheduler_actions\t900\nwp_options\t120\n" ;;
  *"cron event list"*) echo hook,next_run_gmt; for i in $(seq 1 30); do echo "wc_cleanup,2026-01-01 00:00:00"; done; echo "wp_version_check,2099-01-01 00:00:00" ;;
  *"config get WP_DEBUG"*) echo 1 ;;
  *) exit 1 ;;
esac'
stub ps 'case "$*" in
  *"-u "*) printf "  4242 85.0 262144 900 /opt/cpanel/ea-php82/root/usr/bin/php-cgi wp-cron.php\n  4243 1.0 2048 5 bash\n  4244 0.0 3000 1 bash cplt-account.sh review --days 2\n  4245 0.0 900 0 head -15\n" ;;
  *user:32*) printf "alice 50.0 524288 php-fpm: pool alice_example\nalice 30.0 524288 php-fpm: pool alice_example\nbob 5.0 102400 php-fpm: pool bob_example\nmysql 20.0 2097152 /usr/sbin/mysqld\n" ;;
  *rss=,args=*) printf "524288 php-fpm: pool alice_example\n524288 php-fpm: pool alice_example\n102400 php-fpm: pool bob_example\n2097152 /usr/sbin/mysqld\n" ;;
esac'
stub dmesg 'printf "%s\n" "[Thu Nov 26 10:00:00 2026] Out of memory: Killed process 4242 (php-fpm) total-vm:900000kB, anon-rss:500000kB" "[Thu Nov 26 10:05:00 2026] Out of memory: Killed process 4250 (php-fpm) total-vm:900000kB" "[Thu Nov 26 10:09:00 2026] Out of memory: Killed process 900 (mysqld) total-vm:3000000kB" "[Thu Nov 26 11:00:00 2026] eth0: link up"'
stub csf 'printf "%s\n" "$*" >> "$CSF_LOG"'

echo "# syntax"
for f in "$ROOT"/bin/*.sh; do check "bash -n $(basename "$f")" "bash -n '$f'"; done

echo "# jailed shells (CageFS) have no /dev/fd: no process substitution allowed"
check "no '<(' or '>(' in bin/"                "! grep -nE '[<>]\\(' '$ROOT'/bin/*.sh"

echo "# traffic"
make_log > "$T/access.log"; gzip -c "$T/access.log" > "$T/access.log.gz"
build
out="$(bash "$ENGINE" traffic --log "$T/access.log" 2>&1)"; rc=$?
check "traffic exits 0"                       "[ $rc -eq 0 ]"
check "brute force not blocked"               "grep -q 'brute force is NOT being blocked' <<< \"\$out\""
check "single brute-force IP is a candidate"  "grep -qE '^  BLOCK 192\.0\.2\.10 # cplt wp-login brute force' <<< \"\$out\""
check "distributed /16 range is a candidate"  "grep -qE '^  BLOCK 198\.51\.0\.0/16 # cplt REVIEW range' <<< \"\$out\""
check "admin who logged in is never listed"   "! grep -q 'BLOCK 192.0.2.50 ' <<< \"\$out\""
check "scanner is a candidate"                "grep -qE '^  BLOCK 203\.0\.113\.7 # cplt vulnerability scanner' <<< \"\$out\""
check "flood IP is a candidate"               "grep -qE '^  BLOCK 192\.0\.2\.99 # cplt flood' <<< \"\$out\""
check "flood counted as a finding"            "grep -qE '\[!\] +60 req/min from 192\.0\.2\.99' <<< \"\$out\""
check "WordPress-rendered 404s flagged"       "grep -q '404 pages are rendered by WordPress' <<< \"\$out\""
check "MJ12bot counted"                       "grep -qE '400 +MJ12bot' <<< \"\$out\""
check "calendar crawl trap flagged"           "grep -q 'looping through calendar/filter URLs' <<< \"\$out\""
check "duplicate WP-Cron flagged"             "grep -q 'WP-Cron runs twice' <<< \"\$out\""
check "30 min log gap found"                  "grep -qE '\(3[0-9] min\)' <<< \"\$out\""
check "summary explains findings"             "grep -q 'What this means and what to do' <<< \"\$out\""
check "logged-in admin is not a flood"        "! grep -q 'req/min from 192.0.2.50 ' <<< \"\$out\""
check "wp-admin orderby is not a crawl trap"  "! sed -n '/^==== Crawl traps/,/^==== Vuln/p' <<< \"\$out\" | grep -q '192.0.2.50'"
check "xmlrpc abuse flagged with advice"      "grep -q '60 POSTs to xmlrpc.php' <<< \"\$out\" && grep -q 'harden --apply. blocks xmlrpc.php' <<< \"\$out\""
check "xmlrpc IP is a candidate"              "grep -qE '^  BLOCK 203\.0\.113\.30 # cplt xmlrpc abuse \(60 POSTs\)' <<< \"\$out\""
check "block hint counts candidates"          "grep -qE 'block candidate\(s\) are listed above' <<< \"\$out\""
outa="$(CPLT_ALLOW=192.0.2.10 bash "$ENGINE" traffic --log "$T/access.log" 2>&1)"
check "allowlist respected"                   "grep -q 'BLOCK 192.0.2.99 ' <<< \"\$outa\" && ! grep -q 'BLOCK 192.0.2.10 ' <<< \"\$outa\""
out2="$(bash "$ENGINE" traffic --log "$T/access.log.gz" 2>&1)"
check "gzip logs give the same result"        "[ \"\$(grep -c '^  BLOCK' <<< \"\$out\")\" = \"\$(grep -c '^  BLOCK' <<< \"\$out2\")\" ]"
mkdir -p "$H/access-logs"; cp "$T/access.log" "$H/access-logs/site.example-ssl_log"
out3="$(bash "$ENGINE" traffic --days 100000 2>&1)"
check "reads ~/access-logs by default"        "grep -q 'access-logs/site.example-ssl_log' <<< \"\$out3\" && grep -q 'BLOCK 192.0.2.10 ' <<< \"\$out3\""
mkdir -p "$T/tr"; printf '%s\n' "$out" > "$T/tr/u1.traffic.txt"; printf '%s\n' "$out" > "$T/tr/u2.review.txt"
bash "$ROOT/bin/cplt-blocklist.sh" "$T/tr" >/dev/null
check "blocklist merges accounts"             "grep -qE '^192\.0\.2\.10 # cplt 2 accounts - u1: ' '$T/tr/block-candidates.txt' && grep -q 'u2: ' '$T/tr/block-candidates.txt'"

echo "# usage (stub uapi + ps)"
build; truncate -s 51M "$H/public_html/error_log"
out="$(PATH="$STUB:$PATH" bash "$ENGINE" usage 2>&1)"; rc=$?
check "usage exits 0"                         "[ $rc -eq 0 ]"
check "LVE CPU at 95% flagged"                "grep -q '\[!\] CPU Usage: 95 of 100 (95%)' <<< \"\$out\""
check "memory below limit shown, not flagged" "grep -qE '^  Physical Memory Usage +300 of 1024 \(29%\)' <<< \"\$out\""
check "disk usage ignored"                    "! grep -q 'Disk Usage' <<< \"\$out\""
check "long-running PHP flagged"              "grep -q 'PHP process 4242 has been running for 15 min' <<< \"\$out\""
check "own script left out of process list"   "grep -qE '^ +4243 ' <<< \"\$out\" && ! grep -qE '^ +424[45] ' <<< \"\$out\""
check "huge error_log flagged"                "grep -qE '\[!\] .*public_html/error_log' <<< \"\$out\""
check "usage advice printed"                  "grep -q '508 Resource Limit Reached' <<< \"\$out\""

echo "# wp (stub wp-cli)"
out="$(PATH="$STUB:$PATH" bash "$ENGINE" wp 2>&1)"
check "only the WordPress site is checked"    "grep -q 'WordPress: public_html' <<< \"\$out\" && ! grep -q 'WordPress: addon.example' <<< \"\$out\""
check "autoload size flagged"                 "grep -q 'autoloaded options: 1220 KB in 900 rows' <<< \"\$out\""
check "biggest autoloaded option listed"      "grep -qE '585 KB +rewrite_rules' <<< \"\$out\""
check "expired transients flagged"            "grep -q '5000 expired transients' <<< \"\$out\""
check "cron backlog flagged"                  "grep -q 'WP-Cron backlog: 30 events are overdue' <<< \"\$out\""
check "oldest overdue cron event shown"       "grep -q 'oldest: wc_cleanup was due 2026-01-01 00:00:00 UTC' <<< \"\$out\""
check "Action Scheduler backlog flagged"      "grep -q 'Action Scheduler backlog: 350' <<< \"\$out\" && grep -q 'table has 800000 rows' <<< \"\$out\""
check "missing page cache flagged"            "grep -q 'no page cache found' <<< \"\$out\""
check "WP_DEBUG flagged"                      "grep -q 'WP_DEBUG is on' <<< \"\$out\""
out="$(bash "$ENGINE" wp 2>&1)"
check "wp skipped cleanly without wp-cli"     "grep -q 'wp-cli (wp) not found' <<< \"\$out\""

echo "# review"
out="$(PATH="$STUB:$PATH" bash "$ENGINE" review --log "$T/access.log" 2>&1)"; rc=$?
check "review exits 0"                        "[ $rc -eq 0 ]"
check "review has one SUMMARY"                "[ \"\$(grep -c '^==== SUMMARY' <<< \"\$out\")\" = 1 ]"
check "review covers usage, wp and traffic"   "grep -q 'Resource Limit Reached' <<< \"\$out\" && grep -q 'autoloaded' <<< \"\$out\" && grep -q 'SEO/scraper bots' <<< \"\$out\""

echo "# server (stub ps, dmesg, /proc, PHP-FPM files)"
mkdir -p "$T/proc" "$T/fpm"
printf 'MemTotal:        4194304 kB\nMemFree:          102400 kB\nMemAvailable:     204800 kB\nSwapTotal:       2097152 kB\nSwapFree:         524288 kB\n' > "$T/proc/meminfo"
echo '9.50 8.20 7.00 3/400 1234' > "$T/proc/loadavg"
printf '[alice_example]\nuser = alice\ngroup = alice\npm = dynamic\npm.max_children = 20\n' > "$T/fpm/alice.example.conf"
printf '; comment\n[bob_example]\nuser = "bob"\npm = ondemand\npm.max_children = 10\n' > "$T/fpm/bob.example.conf"
d="$(date '+%d-%b-%Y')"
{ for i in 1 2 3; do echo "[$d 10:0$i:00] WARNING: [pool alice_example] server reached pm.max_children setting (20), consider raising it"; done
  echo "[01-Jan-2020 10:00:00] WARNING: [pool bob_example] server reached pm.max_children setting (10), consider raising it"; } > "$T/fpm/error.log"
out="$(PATH="$STUB:$PATH" CPLT_PROC="$T/proc" CPLT_NPROC=2 CPLT_FPM_CONF="$T/fpm/*.conf" CPLT_FPM_LOG="$T/fpm/error.log" bash "$ENGINE" server 2>&1)"; rc=$?
check "server exits 0"                        "[ $rc -eq 0 ]"
check "high load flagged"                     "grep -q '5-minute load 8.20 is more than twice the 2 CPU cores' <<< \"\$out\""
check "low memory flagged"                    "grep -q 'only 4% of the memory is available' <<< \"\$out\""
check "heavy swap flagged"                    "grep -q '75% of swap is in use' <<< \"\$out\""
check "top users summed per account"          "grep -qE '80\.0 +alice +1\.0 GB +2 +2' <<< \"\$out\""
check "pools parsed (quotes, comments)"       "grep -qE 'bob_example +user=bob +pm=ondemand +max_children=10' <<< \"\$out\""
check "max_children total"                    "grep -q '2 pools, pm.max_children adds up to 30 workers' <<< \"\$out\""
check "FPM over RAM budget flagged"           "grep -q 'PHP-FPM may use .* more than the 2.4 GB PHP budget' <<< \"\$out\""
check "recent max_children hits flagged"      "grep -q 'pool alice_example reached max_children 3 times' <<< \"\$out\""
check "old max_children hits ignored"         "! grep -q 'pool bob_example reached' <<< \"\$out\""
check "OOM kills counted"                     "grep -q '3 processes were killed by the OOM killer' <<< \"\$out\" && grep -qE '2 php-fpm' <<< \"\$out\""
check "server advice printed"                 "grep -q 'pm.max_children until the total fits the budget' <<< \"\$out\""

echo "# harden"
build
W="$H/public_html"
before="$(find "$H" -type f -exec md5sum {} + | sort | md5sum)"
out="$(bash "$ENGINE" harden 2>&1)"
check "harden dry-run changes nothing"        "[ \"\$(find '$H' -type f -exec md5sum {} + | sort | md5sum)\" = '$before' ]"
check "dry-run lists actions"                 "grep -q 'would add bot/scanner/probe rules' <<< \"\$out\""
out="$(bash "$ENGINE" harden --apply 2>&1)"; bash "$ENGINE" harden --apply >/dev/null 2>&1
check "rules placed above WordPress block"    "head -1 '$W/.htaccess' | grep -q '^# BEGIN cplt-harden' && grep -q '^# BEGIN WordPress' '$W/.htaccess'"
check "harden is idempotent"                  "[ \"\$(grep -c '^# BEGIN cplt-harden' '$W/.htaccess')\" = 1 ]"
check "bad bots blocked"                      "grep -q 'MJ12bot' '$W/.htaccess'"
check "AI crawlers not blocked by default"    "! grep -q 'GPTBot' '$W/.htaccess'"
check "xmlrpc blocked by default"             "grep -q '<Files xmlrpc.php>' '$W/.htaccess'"
check "uploads PHP execution blocked"         "grep -q 'php\[0-9\]' '$W/wp-content/uploads/.htaccess'"
check "WP robots via mu-plugin"               "grep -q 'Disallow: /\*?\*ical=' '$W/wp-content/mu-plugins/cplt-robots.php'"
check "non-WP site gets robots.txt"           "grep -q 'User-agent: MJ12bot' '$H/addon.example/robots.txt'"
check "original .htaccess backed up"          "ls '$H'/cplt-harden-backup-*/public_html/.htaccess >/dev/null 2>&1"
bash "$ENGINE" harden --apply --keep-xmlrpc --login-filter --block-ai-crawlers >/dev/null 2>&1
check "--keep-xmlrpc leaves xmlrpc open"      "! grep -q '<Files xmlrpc.php>' '$W/.htaccess'"
check "--login-filter adds referer rule"      "grep -q 'wp-login' '$W/.htaccess'"
check "--block-ai-crawlers adds GPTBot"       "grep -q 'GPTBot' '$W/.htaccess'"
out="$(bash "$ENGINE" harden --undo --apply 2>&1)"
check "undo removes .htaccess rules"          "! grep -q 'cplt-harden' '$W/.htaccess' && grep -q '^# BEGIN WordPress' '$W/.htaccess'"
check "undo keeps WordPress rules intact"     "[ \"\$(cat '$W/.htaccess')\" = \"\$(printf '# BEGIN WordPress\nRewriteRule . /index.php [L]\n# END WordPress')\" ]"
check "undo removes uploads rules"            "! grep -q 'cplt-harden' '$W/wp-content/uploads/.htaccess'"
check "undo removes mu-plugin"                "[ ! -e '$W/wp-content/mu-plugins/cplt-robots.php' ]"
check "undo removes robots rules"             "! grep -q 'cplt-harden' '$H/addon.example/robots.txt' 2>/dev/null"
check "undo deletes robots.txt it created"    "[ ! -e '$H/addon.example/robots.txt' ]"
check "undo deletes uploads .htaccess it created" "[ ! -e '$W/wp-content/uploads/.htaccess' ]"
check "undo keeps files that existed before"  "[ -f '$W/.htaccess' ]"
# rules left by cpanel-malware-toolkit 1.1.0 (whose harden moved here)
printf '# BEGIN cpmt-harden (old)\nRewriteRule .* - [F,L]\n# END cpmt-harden\n# BEGIN WordPress\n# END WordPress\n' > "$W/.htaccess"
mkdir -p "$W/wp-content/mu-plugins"; echo '<?php // old' > "$W/wp-content/mu-plugins/cpmt-robots.php"
out="$(bash "$ENGINE" harden 2>&1)"
check "old cpmt-harden rules reported"        "grep -q 'old cpanel-malware-toolkit rules' <<< \"\$out\""
bash "$ENGINE" harden --undo --apply >/dev/null 2>&1
check "undo removes old cpmt-harden rules"    "! grep -q 'cpmt-harden' '$W/.htaccess' && grep -q '^# BEGIN WordPress' '$W/.htaccess' && [ ! -e '$W/wp-content/mu-plugins/cpmt-robots.php' ]"

echo "# uapi domains: server IP never a candidate, HTTP 500 rollback on non-WordPress sites"
STUB2="$T/stub2"; mkdir -p "$STUB2"
printf '#!/usr/bin/env bash\ncase "$*" in\n  *DomainInfo*) printf "%%s" %s ;;\n  *) exit 1 ;;\nesac\n' \
  "'{\"result\":{\"data\":{\"main_domain\":{\"documentroot\":\"$H/public_html\",\"domain\":\"site.example\",\"ip\":\"192.0.2.99\"},\"addon_domains\":[{\"documentroot\":\"$H/addon.example\",\"domain\":\"addon.example\",\"ip\":\"192.0.2.99\"}]}}}'" > "$STUB2/uapi"
# curl: first call (before the change) 200, then 500
printf '#!/usr/bin/env bash\nn=$(cat "%s/curl.n" 2>/dev/null || echo 0); echo $((n+1)) > "%s/curl.n"\n[ "$n" -eq 0 ] && printf 200 || printf 500\n' "$T" "$T" > "$STUB2/curl"
chmod +x "$STUB2/uapi" "$STUB2/curl"
out="$(PATH="$STUB2:$PATH" bash "$ENGINE" traffic --log "$T/access.log" 2>&1)"
check "server's own IP (from uapi) not listed" "! grep -q 'BLOCK 192.0.2.99 ' <<< \"\$out\" && ! grep -q 'req/min from 192.0.2.99 ' <<< \"\$out\" && grep -q 'BLOCK 192.0.2.10 ' <<< \"\$out\""
build; rm -f "$H/public_html/wp-config.php"   # two non-WordPress sites
out="$(PATH="$STUB2:$PATH" bash "$ENGINE" harden --apply 2>&1)"
check "non-WP site: HTTP 500 rolls rules back" "grep -q 'https://addon.example returned HTTP 500 after the change - rules removed' <<< \"\$out\" && ! grep -q 'cplt-harden' '$H/addon.example/.htaccess'"
bash "$ENGINE" harden --undo --apply >/dev/null 2>&1

echo "# cplt-root.sh --block-ips (stub csf)"
cat > "$T/ips.txt" <<'EOF'
# comment
192.0.2.10 # brute force
  BLOCK 198.51.0.0/16 # cplt REVIEW range: distributed wp-login brute force
192.0.2.10 # duplicate
10.1.2.3
203.0.0.0/8
192.0.2.0/24
2001:db8::5
fe80::1
not-an-ip
EOF
export CSF_LOG="$T/csf.log"
out="$(PATH="$STUB:$PATH" CPLT_TEST=1 CPLT_SERVER_IPS=192.0.2.200 bash "$ROOT/bin/cplt-root.sh" --block-ips "$T/ips.txt" 2>&1)"
check "preview counts valid entries"          "grep -q 'Backend: csf   entries to block: 3   skipped: 5' <<< \"\$out\""
check "private range refused"                 "grep -q 'skip 10.1.2.3: private/reserved' <<< \"\$out\""
check "wide range refused"                    "grep -q 'skip 203.0.0.0/8: wider than /16' <<< \"\$out\""
check "range with server IP refused"          "grep -q \"skip 192.0.2.0/24: contains this server's IP\" <<< \"\$out\""
check "link-local IPv6 refused"               "grep -q 'skip fe80::1: private/link-local' <<< \"\$out\""
check "preview blocks nothing"                "[ ! -e '$CSF_LOG' ]"
out="$(PATH="$STUB:$PATH" CPLT_TEST=1 CPLT_SERVER_IPS=192.0.2.200 bash "$ROOT/bin/cplt-root.sh" --block-ips "$T/ips.txt" --ttl 2 --yes 2>&1)"
check "--yes blocks via csf with ttl"         "[ \"\$(grep -c '^-td .* 172800 cplt ' '$CSF_LOG')\" = 3 ] && grep -q '^-td 2001:db8::5 ' '$CSF_LOG'"
check "report summary"                        "grep -q 'Blocked 3 of 3 via csf' <<< \"\$out\""

echo; echo "passed=$PASS failed=$FAIL"; [ "$FAIL" -eq 0 ]
