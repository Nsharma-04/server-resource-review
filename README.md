# Review and fix high resource usage on server or cPanel account

**cPanel Load Toolkit (cplt)**

Bash scripts that find out **why a cPanel account or server uses too much CPU and
RAM**, and fix the safe parts. They work inside a single cPanel account (also in
jailed shells / CageFS), across a whole reseller as root, or remotely over SSH.

Built from a real case: a WordPress events site kept going down. Not because of
visitors, but because SEO bots looped through endless calendar URLs, a botnet
hammered `wp-login.php` with every attempt answered `200`, scanners made WordPress
render a 45 KB 404 page for every `.env` probe, and WP-Cron ran from page loads
and a system cron at the same time. See [docs/load-review.md](docs/load-review.md).

> **Safe by default.** Every command is read-only except `harden --apply`.
> `harden` backs up every file it touches, removes its own `.htaccess` rules again if
> the site answers HTTP 500, and everything it adds can be removed with
> `harden --undo --apply`. Blocking IPs needs `--yes` and refuses private ranges and
> the server's own IPs.

> Looking for malware cleanup? That is a separate project:
> [cpanel-malware-toolkit](https://github.com/Nsharma-04/cpanel-malware-toolkit).

## Which command do I need?

| Question | Command | Runs as |
|---|---|---|
| "Why is my site slow / down?" | `review` (= `usage` + `wp` + `traffic`) | cPanel user |
| "Am I hitting my CPU/RAM limits (508 errors)?" | `usage` | cPanel user |
| "Is my WordPress database or WP-Cron the problem?" | `wp` | cPanel user |
| "Which bots / attacks hit the site?" | `traffic` | cPanel user (or root with `--log`) |
| "Fix it" | `harden`, then `harden --apply` | cPanel user |
| "Is PHP-FPM sized right? OOM kills? Which account is busy?" | `server` | root |
| "Block the attackers" | `cplt-root.sh --block-ips FILE` | root |

Every report ends with a **plain-language summary**: what each finding means and the
next command to run.

## Contents

| Script | Runs as | Purpose |
|---|---|---|
| `bin/cplt-account.sh` | cPanel user (root for `server`) | Engine: `review`, `usage`, `wp`, `traffic`, `harden`, `server` |
| `bin/cplt-root.sh` | root | Runs the engine for every account of a reseller (or a list, or all), plus `server` and `--block-ips` (Imunify360 or CSF) |
| `bin/cplt-remote.sh` | your workstation | Streams the engine over SSH to one or more accounts (no root needed) |
| `bin/cplt-blocklist.sh` | anywhere | Merges the block candidates of many reports into one list to review |
| `tests/run-tests.sh` | anywhere | Synthetic logs, fake cPanel home and stub tools; tests every check |

## Quick start

### 1. Inside one account (cPanel > Terminal, or SSH)

```bash
curl -fsSLO https://raw.githubusercontent.com/Nsharma-04/server-resource-review/main/bin/cplt-account.sh
bash cplt-account.sh review --days 2      # read-only
bash cplt-account.sh harden               # shows the changes it would make
bash cplt-account.sh harden --apply
bash cplt-account.sh harden --undo --apply   # revert everything
```

### 2. As root, for a reseller, some accounts or the whole server

```bash
git clone https://github.com/Nsharma-04/server-resource-review.git && cd server-resource-review
bin/cplt-root.sh server                               # PHP-FPM vs RAM, OOM kills, top users
bin/cplt-root.sh --reseller RESELLER review --days 2  # every account + server, one folder
bin/cplt-root.sh --users user1,user2 harden           # dry-run, then add --apply
bin/cplt-root.sh --block-ips /root/cplt-reports-*/block-candidates.txt --ttl 7   # preview
bin/cplt-root.sh --block-ips /root/cplt-reports-*/block-candidates.txt --ttl 7 --yes
```

Reports go to `/root/cplt-reports-<timestamp>/` (`--out DIR` to change),
one file per account, plus `server.txt` and `block-candidates.txt`.
`--parallel N` runs several accounts at once.

### 3. From your workstation over SSH (no root)

```bash
bin/cplt-remote.sh -H server.example.com -i ~/.ssh/key -u user1,user2 review --days 2
```

## What it checks

**`usage`** - cPanel resource usage (`uapi ResourceUsage`; CloudLinux LVE CPU, memory,
entry processes) flagged at 90% of the limit, `lveinfo` history if available, the
account's busiest processes, PHP processes running for 5+ minutes, error logs over 50 MB.

**`wp`** (needs wp-cli) - autoloaded options over 800 KB and the biggest ones, 1,000+
expired transients, WP-Cron events overdue by an hour and hooks scheduled thousands of
times, WooCommerce Action Scheduler backlog and table size, biggest tables, missing page
cache, `WP_DEBUG` on.

**`traffic`** - one pass over the access logs (plain or `.gz`): wp-login brute force
(including distributed ranges), xmlrpc abuse, aggressive SEO/scraper bots,
calendar/shop crawl traps, vulnerability scanners and WordPress-rendered 404s, floods,
referrer spam, duplicate WP-Cron, log gaps of 15+ minutes on a busy site. Prints
**block candidates**; never private IPs, the server itself, `CPLT_ALLOW`, or IPs that
logged in to WordPress.

**`server`** (root) - load against CPU cores, available memory and swap, top users by
CPU/RAM, the sum of PHP-FPM `pm.max_children` × average worker size against the RAM,
pools that reached `pm.max_children`, OOM kills, MySQL queries running 30 s+, CloudLinux
accounts that hit their limits.

**`harden`** - see the table in [docs/load-review.md](docs/load-review.md#2-fix-at-the-site-no-root-needed).

## Options

| Option | Commands | Meaning |
|---|---|---|
| `--days N` | traffic, usage, server, review | days of logs (default 7) |
| `--log FILE` | traffic, review | analyse this log instead of `~/access-logs` (repeatable, `.gz` ok) |
| `--apply` | harden | make the changes (default: dry-run) |
| `--undo` | harden | remove everything harden added (with `--apply`) |
| `--login-filter` | harden | refuse wp-login POSTs that do not come from the login page |
| `--keep-xmlrpc` | harden | leave `xmlrpc.php` open (automatic when Jetpack is installed) |
| `--block-ai-crawlers` | harden | also block GPTBot, ClaudeBot, CCBot … |
| `--no-cron` | harden | leave WP-Cron alone |
| `--wp-cleanup` | harden | delete expired WordPress transients |

Environment: `CPLT_ALLOW="ip ip"` never lists these IPs as block candidates;
`CPLT_PHP_RAM_PCT` (default 60) is the share of RAM PHP-FPM may use in the `server` check.

## Requirements

Bash 4+, GNU coreutils/findutils, awk, gzip. Optional: `uapi` (cPanel), `wp` (wp-cli),
`curl` (HTTP 500 rollback check), `flock`, `lveinfo` (CloudLinux), `csf` or
`imunify360-agent` (blocking), `mysqladmin`.

**Jailed shells.** cPanel jailshell / CageFS have no `/dev/fd`, so the scripts never
use bash process substitution; CI fails if it appears in `bin/`.

## Development

```bash
bash tests/run-tests.sh
shellcheck -S warning bin/*.sh tests/*.sh
```

Test fixtures use documentation addresses only (`192.0.2.0/24`, `198.51.100.0/24`,
`203.0.113.0/24`, `2001:db8::/32`).

## License

MIT - see [LICENSE](LICENSE).
