# TODO

Known gaps and planned work, ordered by what would most improve the
deployment. Item numbers are stable (the README refers to them); finished
items are kept only as a one-line entry under **Shipped**.

Legend: **OPEN** not started / **PARTIAL** shipped but incomplete or
unverified / **DONE** shipped and believed working.

## Do next

### 23. Automated testing — OPEN

The highest-leverage item. A `nixosTest` that boots the stack and exercises
LMTP delivery, IMAP login, both submission ports (587/465), spam training and
DKIM signing would have caught several shipped bugs on the first run.

### 4. Backup strategy — OPEN

Nothing backs up `state-directory` (host paths, not in-container ones):

| Path (with `state-directory = /var/lib/mail`) | Loss means |
| --- | --- |
| `/var/lib/mail/mail` | Unrecoverable. User mailboxes. |
| `/var/lib/mail/dkim` | Republish DNS, plus a window of failed verification. |
| `/var/lib/mail/redis` | Weeks of accumulated spam training. |
| `/var/lib/mail/dovecot` | Recoverable -- indexes and Sieve scripts rebuild. |
| `/var/lib/mail/postfix` | Queued mail in flight at backup time. |
| `/var/lib/mail/antivirus` | Nothing; freshclam re-fetches. |

`services.restic.backups` over the first three is the obvious shape. Redis
should be snapshotted while consistent -- a plain copy of a live `dump.rdb`
can be torn. Test a restore.

### 2. Intrusion prevention — PARTIAL, verify

The jails used to match nothing (container logs never reached the host
journal, `postfix-sasl` is not a filter in fail2ban 1.1, the stock dovecot
filter predates 2.4's log format, and bans in `INPUT` miss DNAT'd traffic).
Now:

- the smtp and imap containers keep their journal in
  `<state-directory>/journal/{smtp,imap}` (machine id pinned, 256M cap), and
  the jails read it with `backend = systemd[journalpath=...]`;
- `mail-smtp-auth` uses `postfix[mode=auth]`; `mail-imap-auth` uses a small
  2.4-aware filter defined in mail-server.nix;
- bans go into `FORWARD`, assuming the iptables banaction.

To verify on the host: `journalctl -D <state-directory>/journal/imap -u
dovecot` shows real client addresses in `rip=`, and
`fail2ban-client status mail-imap-auth` counts failures after a bad login
from outside. If `rip=` shows a podman gateway address instead, the ports are
going through a userland proxy and banning by IP will not work.

### 6. Monitoring alerts — OPEN

Metrics are exposed; nothing alerts on them. Worth having: queue length,
service down, disk space, certificate expiry, DKIM signing failures.

## Open

### 25. Dovecot 2.4 migration — PARTIAL

Both Dovecot instances (imap, and the smtp container's SASL-only one) are
migrated to 2.4 and were exercised against 2.4.5 (delivery, Sieve, FTS, quota,
LDAP, OAuth2, metrics). Awaiting deployment on germany.

Cutover notes:

- Expect a full FTS reindex (`doveadm fts rescan -A`, then
  `doveadm index -A -q '*'`) and a one-off vsize scan by the `count` quota
  driver.
- Metric names changed (`dovecot_auth_success_total`,
  `dovecot_imap_command_total{cmd_name=...}`, ...); the `/metrics/dovecot` URL
  did not.
- `dovecot_storage_version = 2.3.0` keeps rollback possible; bump to 2.4.0
  once settled.

### 16. Redis persistence — PARTIAL

The volume now points at `/var/lib/redis-rspamd`, where Redis actually writes
(previously nothing persisted). Save/appendonly policy is still Redis' default.

### 5. Log retention/aggregation — OPEN

Logs are in journald with default retention. Container logging complicates
shipping them anywhere; see the README. At minimum, set journald
`SystemMaxUse` / `MaxRetentionSec`.

### 8. Greylisting — OPEN

Rspamd's greylist module exists but is not enabled. Trade-off: first-time
senders are delayed 5-15 minutes.

### 11. Certificate auto-renewal — OPEN

Certs are supplied to the module as directories; renewal (ACME) is the host's
job, and nothing reloads Postfix/Dovecot on renewal.

### 17. DNS blacklist recommendations — OPEN

Document the trade-offs. Reasonable defaults for `blacklist.dns`:
`zen.spamhaus.org`, `bl.spamcop.net`, `b.barracudacentral.org`.
`dnsbl.sorbs.net` is aggressive; use with caution.

### 18. Sieve documentation — PARTIAL

The spam/ham training scripts are real files in `./sieves`; how the training
loop works is not yet written up in the README.

### 24. Health checks — OPEN

Nothing beyond systemd unit status. A periodic probe of 25/587/465/993,
`doveadm auth test`, `rspamc ping` and clamd would do.

### 19. Vacation/autoresponder — OPEN

### 20. Compliance archive — OPEN

Only if needed.

### 21. Webmail — OPEN

Not part of this module. Also the strongest reason to add OAuth.

### 22. SRS — OPEN

Only needed if forwarding mail trips SPF. `useSrs` was removed upstream in
favour of `services.pfix-srsd`.

## Shipped

| # | Item | Note |
| --- | --- | --- |
| 1 | Secrets management | LDAP bind password, outpost token and the three `internal-secrets.*` are all runtime paths; no build-seed fallback. |
| 3 | DMARC | Checking is on. Aggregate *reporting* is deliberately off — it needs a real org_name and a `rspamd_dmarc_report` timer. |
| 7 | Rate limiting | On the submission listeners only; applying it in main.cf throttled inbound mail from busy peers. |
| 9 | Recipient validation | LDAP recipient maps. |
| 10 | Mail quotas | Off by default; `quota.enable = true` to use. |
| 12 | TLSv1.1 deprecation | Expressed as `>=TLSv1.2`. |
| 13 | Hardcoded UID/GID 5025 | Deliberate; documented in the README. |
| 14 | DNS documentation | See README. |
| 15 | Hyperscan | `antispam.hyperscan = false` rebuilds rspamd without vectorscan for pre-SSE4.2 CPUs (e.g. the Xeon L5420). Drop that setting after moving to newer hardware. |

## Not yet itemised

Eight host-verification questions from the repository review (does fail2ban
match anything, is per-user Sieve storage writable, is IPv6 reachable, is the
metrics port exposed, ...). These need a running deployment to settle rather
than a code change.

Keep this file current when items change status — it has drifted badly
before.
