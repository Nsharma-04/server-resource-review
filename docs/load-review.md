# Reviewing and fixing high CPU / RAM on a cPanel account

A slow or crashing cPanel site is rarely "just too many visitors". Most of the time
the server runs PHP for requests that should never reach PHP, WordPress drags a
bloated database around on every page, or PHP-FPM is allowed to start more workers
than the RAM can hold. This guide walks through finding the cause and fixing it.

## Case study (anonymised)

A WordPress site with an events-calendar plugin kept going down after a server move.
One day of access logs (about 20,000 requests) showed:

| Share | What | Why it hurt |
|---:|---|---|
| ~32% | Bots (mostly MJ12bot, DotBot, SemrushBot, SERanking) crawling `/events/photo/<date>/page/N/?ical=1&eventDisplay=past` and similar | Every date / page / `ical` combination is a separate uncached page with heavy database queries |
| ~300 IPs | A distributed scraper with a fake Chrome user agent, 7-11 calendar requests per IP | Stays under any per-IP rate limit |
| ~1,500 | `POST /wp-login.php` from ~1,100 IPs, **all answered 200** | Nothing blocked them; each attempt boots WordPress and hashes a password |
| ~600 | Scanners asking for `.env`, `secrets.json`, `docker-compose.yml`, `website.zip` … | WordPress rendered a 45 KB themed 404 page for each one |
| 500 | One IP requesting `/` with fake referrers (referrer spam) | |
| 3 bursts | ~165 homepage requests in 4 minutes from cloud IPs | |
| - | WP-Cron started by page loads **and** by a system cron every minute | After each outage ~13 cron runs started within 2 seconds |

The access log stopped for 18-44 minutes several times: the site was down
(PHP-FPM workers exhausted).

## 1. Measure

As the cPanel user (cPanel Terminal or SSH, jailed shells are fine):

```bash
bash cplt-account.sh review --days 2     # usage + wp + traffic, one summary
```

Or one part at a time:

| Command | Looks at |
|---|---|
| `usage` | cPanel / CloudLinux limits (CPU, memory, entry processes) via `uapi ResourceUsage`, `lveinfo` if available, the account's busiest processes, PHP processes running 5+ minutes, error logs over 50 MB |
| `wp` | per WordPress site (needs wp-cli): autoloaded options size and the biggest ones, expired transients, WP-Cron backlog and the most scheduled hooks, WooCommerce Action Scheduler backlog and size, biggest tables, page / object cache, `WP_DEBUG` |
| `traffic` | access logs: brute force, xmlrpc, SEO bots, calendar/shop crawl traps, scanners and WordPress-rendered 404s, floods, referrer spam, duplicate WP-Cron, outage-like log gaps, **block candidates** |

As root, the server view:

```bash
bin/cplt-account.sh server --days 7
```

| Check | Problem it finds |
|---|---|
| Load and memory | load above 2× CPU cores, under 10% memory available, swap over half used |
| Top users | which account's processes use the CPU and RAM right now |
| PHP-FPM vs RAM | the sum of `pm.max_children` over all pools × the average worker size, against 60% of the RAM (`CPLT_PHP_RAM_PCT`) |
| max_children reached | pools that ran out of workers (`server reached pm.max_children` in the PHP-FPM error logs) |
| OOM kills | processes the kernel killed because RAM ran out (`dmesg`, or `journalctl -k`) |
| MySQL | queries running 30 s or longer (`mysqladmin processlist`) |
| CloudLinux | accounts that hit their LVE limits (`lveinfo`) |

Read the `[!]` lines and the SUMMARY first. Every summary says what each finding
means and the next command to run.

## 2. Fix at the site (no root needed)

```bash
bash cplt-account.sh harden              # dry-run: lists every change
bash cplt-account.sh harden --apply
bash cplt-account.sh harden --apply --login-filter   # if wp-login brute force was reported
bash cplt-account.sh harden --apply --wp-cleanup     # also delete expired transients
```

What it changes, and why it is safe:

| Rule | Effect | Who is NOT affected |
|---|---|---|
| SEO/scraper bot list | `403` | Google, Bing, Apple, DuckDuckGo, Yandex, Baidu, real visitors |
| Scanner tools / empty UA | `403` on GET/HEAD | POST webhooks (payment gateways), the server's own `Wget` cron |
| Bots on calendar/filter URLs | `403` | Visitors using the calendar and shop filters |
| Missing `.yml`/`.zip`/`.sql`/`.env`/… | static `404` | Files that exist are served normally |
| Existing sensitive files | `403` | - |
| `xmlrpc.php` | `403` | Skipped automatically when Jetpack is installed (`--keep-xmlrpc` to force) |
| `--login-filter` | `403` for login POSTs without a same-site referrer | Normal logins from the login form |
| `--block-ai-crawlers` | `403` for GPTBot, ClaudeBot, CCBot … | Off by default: a business decision |
| PHP in uploads | denied | Images and documents |
| robots.txt | bots told to stay out of crawl traps | Normal pages and sitemaps |
| WP-Cron | one `flock`-locked system cron every 5 minutes + `DISABLE_WP_CRON` | Scheduled posts and WooCommerce jobs still run |
| `--wp-cleanup` | expired transients deleted | Valid cache entries |

The original of every file is copied to `~/cplt-harden-backup-YYYYMMDD/` before the
first change. If the home page returns HTTP 500 right after `.htaccess` is written,
harden removes the rules again. Everything (except deleted expired transients) is
reversible with `harden --undo --apply`.

WordPress database bloat is reported, not changed automatically: removing an
autoloaded option or purging Action Scheduler rows needs a human to decide which
plugin owns them. Take a database backup first.

## 3. Fix at the server (root)

```bash
bin/cplt-root.sh --users USER review --days 2         # every report + block-candidates.txt
less /root/cplt-reports-*/block-candidates.txt        # review, remove anything you recognise
bin/cplt-root.sh --block-ips /root/cplt-reports-*/block-candidates.txt --ttl 7 --yes
```

- Prefer `--ttl` for botnet IPs: they rotate, and permanent lists only grow.
- `/16` ranges are marked `REVIEW`. Block them only when they are clearly hosting / proxy
  networks, never a large consumer ISP your customers use.
- `--block-ips` refuses private ranges, ranges that contain the server's own IPs, and
  ranges wider than `/16` (IPv4) or `/32` (IPv6) unless `--allow-wide`.
- Enable brute-force protection for `wp-login.php` and `xmlrpc.php` (cPHulk, CSF LFD,
  or Imunify360 WAF).
- Size PHP-FPM `pm.max_children` to the RAM: `(RAM for PHP) / (average PHP worker RSS)`
  across **all** pools. Too high means OOM kills during a bot wave; too low means `503`s.
  `pm = ondemand` suits small sites.
- Compare OOM kills and `reached pm.max_children` times with the log gaps from `traffic`.

## 4. Check again

Run `review` again a day later. The bot, crawl-trap and scanner numbers should drop
to near zero, logins should show `403` instead of `200`, the cron backlog should be
gone, and the log gaps and OOM kills should stop.
