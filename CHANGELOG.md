# Changelog

## 1.0.1

Fixes from the first run on a live cPanel server (jailed shell).

- `traffic`: an IP that logged in to WordPress is no longer reported as a flood (block
  candidates already skipped it); wp-admin list screens (`orderby=`) no longer count as
  crawl traps.
- `traffic`: 50+ xmlrpc.php POSTs are now a finding with advice; the summary says how many
  block candidates there are whenever there are any.
- The server's own IPs are taken from cPanel's domain list too (`hostname -I` does not
  work in jailed shells), so they are never block candidates.
- `harden`: the HTTP 500 check and rollback now also cover non-WordPress sites (URL from
  cPanel's domain list).
- `harden --undo`: files that harden created (`robots.txt`, `uploads/.htaccess`) are
  deleted again instead of being left empty.
- `wp`: shows the oldest overdue WP-Cron event, and reports when none of the events ran on
  time (WP-Cron not running at all).
- `usage`: the toolkit's own processes are left out of the process list.


## 1.0.0

First release as a separate project. `traffic`, `harden`, the block-candidate merger and
IP blocking come from cpanel-malware-toolkit 1.1.0, which is now malware-cleanup only.

### New
- `review`: usage + wp + traffic for one account with one plain-language summary.
- `usage`: cPanel / CloudLinux LVE resource usage (`uapi ResourceUsage`, `lveinfo`),
  busiest processes, PHP processes running 5+ minutes, error logs over 50 MB.
- `wp`: autoloaded options size and biggest options, expired transients, WP-Cron backlog
  and most scheduled hooks, Action Scheduler backlog/size, biggest tables, page/object
  cache, `WP_DEBUG`.
- `server` (root): load vs cores, memory and swap, top users by CPU/RAM, PHP-FPM
  `pm.max_children` vs RAM, pools that reached `pm.max_children`, OOM kills, long MySQL
  queries, CloudLinux accounts hitting limits.
- `harden --wp-cleanup` deletes expired transients.
- `cplt-root.sh` (was `cpmt-reseller.sh`): runs `server` once and the engine per account;
  `review` also writes `server.txt` and `block-candidates.txt`.

### Changed
- Works in jailed shells (CageFS / jailshell) without `/dev/fd`: no process substitution
  anywhere; CI fails if `<(` or `>(` appears in `bin/`.
- Prefix `cpmt` -> `cplt` (`CPLT_ALLOW`, `# BEGIN cplt-harden`, `cplt-robots.php`,
  `~/cplt-harden-backup-*`). `harden --undo --apply` also removes everything the old
  toolkit's `harden` added (`cpmt-harden` blocks, `cpmt-robots.php`, its cron line and
  `DISABLE_WP_CRON`), and `harden` warns when such old rules are still present.
