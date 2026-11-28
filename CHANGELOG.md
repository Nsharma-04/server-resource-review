# Changelog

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
