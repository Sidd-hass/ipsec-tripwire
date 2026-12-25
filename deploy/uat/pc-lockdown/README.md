# Real PC: MariaDB + database lock on Detach

Live on the real PC since 2026-12-24 (tested end to end the same day). The test VM version of this flow is in
[../../test-pc/RUN-THE-TEST.md](../../test-pc/RUN-THE-TEST.md); this page is the production one.

**What it does:** a Detach (Telegram, by an admin) cuts t2 + t3. The PC then deletes its t3 config, stops MariaDB
cleanly, locks it, and reboots. After the reboot MariaDB stays stopped, also after `./sentinel restore`, until
someone types the **admin key** on the PC.

| Key | What it is for | Where it is typed |
|---|---|---|
| T2 / T3 tunnel keys | rebuild the tunnels | laptop, `./sentinel restore` |
| Admin key | allow MariaDB to start again | PC, `lockdown unlock` |
| DB password (`dtuser`) | the app logs in to MariaDB | the app's config (copy: laptop `build/uat/appdb.cnf`) |

None of them can replace another. Keep all of them in the password manager.

## Files

| File | What | On the PC |
|---|---|---|
| `mariadb-setup.sh` | installs MariaDB 10.6, 127.0.0.1 only, no anonymous users / remote root / test DB. No firewall change | ran once |
| `lockdown.json` | the lock: `services` (start order), reboot on Detach, health checks. No key or hash in it | block `isolation_agent.lockdown` of `/etc/sentinel/sentinel.json` |
| `install-lockdown.sh` | installs the Sentinel code + the lock block (keeps a key already set), restarts the agents. Refuses while the PC is isolated | ran from `/root/pc-lockdown/` |
| `test_appdb.py` | app-style DB test (PyMySQL): login, write + read back, rollback, privileges, localhost only | `/root/test_appdb.py` |
| `snapshot_runtime.sh` | read-only snapshot of what lives only in memory (firewall, bans, routes, sysctl, ...), to compare before/after a reboot | `/root/snapshot_runtime.sh` |

## As installed

- MariaDB 10.6.23, `127.0.0.1:3306` only. Database `appdb` (utf8mb4), user `dtuser`@localhost + @127.0.0.1 with
  rights on `appdb` only. MariaDB `root` = socket login (system root, no password).
- The DB password is only in the laptop file `build/uat/appdb.cnf` (private, git-ignored) and, hashed, in MariaDB.
  The PC keeps no plain copy.
- Locked services: `mariadb`, `supervisor`, `nginx` + process guard (live since 2026-12-25, see below).
- Telegram admins: in `TELEGRAM_ADMIN_IDS` of `/etc/sentinel/telegram.env` on the proxy (and `build/uat/telegram.env`).

## Install from scratch (as done on 2026-12-24)

PC must be on t3 and **not isolated** (`./sentinel restore` first), else the restarted agent locks MariaDB at once.
```bash
# laptop
scp deploy/uat/pc-lockdown/mariadb-setup.sh pc:/root/ && ssh pc 'bash /root/mariadb-setup.sh'
S=$(mktemp -d); (cd src && tar --exclude=__pycache__ -czf $S/sentinel.tgz sentinel)
cp deploy/uat/pc-lockdown/{lockdown.json,install-lockdown.sh} $S/
ssh pc 'mkdir -m 700 -p /root/pc-lockdown' && scp $S/* pc:/root/pc-lockdown/
ssh pc 'cd /root/pc-lockdown && bash install-lockdown.sh'    # "database lockdown armed for mariadb (unlocked)"
```
Then **set the admin key** on the PC (typed twice, hidden, at least 12 characters; nothing is shown or stored in
clear: save exactly what you type in the password manager first):
```bash
ssh pc
cd /opt/sentinel && SENTINEL_CONFIG=/etc/sentinel/sentinel.json python3 -m sentinel.lockdown set-key
```
Check you remember it (changes nothing):
```bash
cd /opt/sentinel && SENTINEL_CONFIG=/etc/sentinel/sentinel.json python3 -c "
import getpass
from sentinel import lockdown
print('correct key' if lockdown.check_key(getpass.getpass('admin key: '), lockdown.cfg()['admin_key_hash']) else 'WRONG key')"
```

## Detach → restore → unlock

1. **Detach** in Telegram (admins only). Within ~1 s the PC deletes t3.conf, stops MariaDB (clean InnoDB shutdown),
   locks it; ~5 s later it reboots; ~15 s later it is back, still cut and locked.
   Check: `ssh pc 'systemctl is-active mariadb; ls /var/lib/sentinel/db-locked'` → `inactive` + the file.
   A manual `systemctl start mariadb` does nothing (the lock rule refuses it; the watchdog stops it again).
2. **Restore** the tunnels on the laptop (T2 + T3 keys): `cd ~/sentinel && ./sentinel restore` → *OK: dev2 answers
   200*. MariaDB is **still locked**.
3. **Unlock** on the PC (admin key):
   ```bash
   ssh pc
   cd /opt/sentinel && SENTINEL_CONFIG=/etc/sentinel/sentinel.json python3 -m sentinel.lockdown unlock
   ```
   → `UNLOCKED: mariadb: running`. Status anytime: same command with `status` instead of `unlock`.
4. **Check the data** (optional): copy the login in, test, remove it again:
   ```bash
   scp build/uat/appdb.cnf pc:/root/appdb.cnf
   ssh pc 'chmod 600 /root/appdb.cnf; python3 /root/test_appdb.py; shred -u /root/appdb.cnf'   # RESULT: ALL OK
   ```

**Lost or mistyped admin key:** on the PC as root, `... python3 -m sentinel.lockdown set-key` sets a new one (also
while locked), then unlock with the new key. Telegram reports every key change (🔑).

**"uat-proxy reported an error" during restore:** usually harmless: the proxy's own t2 reconnect got there first
and the restore's request was refused as a duplicate. Step 4 of the restore is the real check.

## Frappe app + nginx in the lock (installed and Detach-tested 2026-12-25)

Frappe runs under **supervisor** (web, socketio, workers, scheduler and its own redis), so the lock covers:

| Order (start) | Service | What it stops | Health check on unlock |
|---|---|---|---|
| 1 | `mariadb` | the database | `mariadb-admin ping` |
| 2 | `supervisor` | the whole Frappe app | `/api/method/ping` on 127.0.0.1:8000 |
| 3 | `nginx` | every web listener: tunnel t3 and the temporary public one (198.51.100.40:80) | ping through 172.31.3.2:443 |

Detach stops them in reverse (nginx → app → database), then reboots. After the reboot and after `./sentinel restore`
all three stay stopped until the admin key. `unlock` starts database → app → nginx and checks each one.

**Process guard** (`guard_users`: frappe, mysql): the unit lock stops systemd, but someone could start the app by
hand (`bench start`, gunicorn, redis as frappe) or `mysqld` directly. While locked, every process of those users is
stopped (SIGTERM, SIGKILL after 30 s), at lock time and every 5 s by the watchdog, and Telegram is told. So while
locked even `su - frappe` shells are closed: inspect files as root instead.

Root on the PC can still undo it by hand (it is not encryption): the watchdog re-locks within 5 s and reports it.
**Revoke frappe's temporary sudo** (`rm /etc/sudoers.d/90-frappe-temp`), or frappe can do the same.

Install (PC on t3, **not isolated**; restarts only the Sentinel agents, no reboot, the admin key stays):
```bash
S=$(mktemp -d); (cd src && tar --exclude=__pycache__ -czf $S/sentinel.tgz sentinel)
cp deploy/uat/pc-lockdown/{lockdown.json,install-lockdown.sh} $S/ && scp $S/* pc:/root/pc-lockdown/
ssh pc 'cd /root/pc-lockdown && bash install-lockdown.sh'  # "database lockdown armed for mariadb, supervisor, nginx"
```
Then test once: Detach → check all three stopped + `su - frappe -c "sleep 60"` is killed → restore → unlock.

## Before a reboot / for rollback

- `ssh pc '/root/snapshot_runtime.sh before'` then after the reboot `... after`, copy both to
  `build/uat/pc-snapshots/` and `diff -r` them. 2026-12-24 result: identical (all fail2ban bans came back).
- Old code + config before the lock: `/root/opt-sentinel.before-lockdown-20261224-070722`,
  `/root/sentinel.json.before-lockdown-20261224-070722`.
