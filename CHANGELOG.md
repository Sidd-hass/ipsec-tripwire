# Sentinel UAT change log
Every change made to the servers is made in this folder first (code, config, docs), then installed. This file
records what changed, why, and what is live. Details: UAT-SETUP.md §15 and §16.

## 2026-12-23
| Time (UTC) | Change | Files | Servers |
|---|---|---|---|
| ~07:30 | Real-chain VM test PASSED (Telegram Detach: locked in 1.4 s, clean MariaDB shutdown, reboot, restore kept it locked, admin key unlocked; 671 writes = 671 rows). DEMO.md: new step 12 (real chain with the VM) + step 13 (who holds the lock, where the key is checked, DB credentials vs admin key, change / lost key, how safe) + troubleshooting (office blocks UDP 443: use the hotspot). Cleanup: `PREREQUISITES.md` (outdated pre-deployment checklist) and `deploy/test-pc/REAL-CHAIN-TEST.md` (replaced by RUN-THE-TEST.md) moved to `~/sentinel-removed-2026-12-23/`; SETUP-FROM-SCRATCH.md trimmed to building the VM (its test half repeated RUN-THE-TEST with the old firewall trick; full copy kept there too); README lists the current docs | `DEMO.md`, `README.md`, `deploy/test-pc/*` | none |
| ~05:50 | `./sentinel status` crashed ("Argument list too long": the controller state is now >128 KB and was passed as one argument) - now passed through a pipe. `restore_all.sh`: `SKIP_PC=1` leaves the real PC cut (its t3.conf stays deleted) so the test VM can take t3. New `deploy/test-pc/RUN-THE-TEST.md`: the test from the cut state, with the exact trigger mechanism. Also: test-pc configs as files in `deploy/test-pc/files/` + `make_pc_config.py`; shortcut `vm` renamed `tvm` in the guides (`vm` is a mgetty program on the laptop) | `sentinel`, `deploy/uat/restore_all.sh`, `deploy/test-pc/*` | none |
| ~05:15 | Lockdown fix: the watchdog no longer reports our own shutdown during lock() as "someone tried to start the locked database" (seen in the VM run); retested: exactly backend_detached, db_locked, incident_resolved, backend_reattached (still LOCKED), db_unlocked. DEMO.md step 11 now uses the KVM VM (`./testpc.sh`), all its commands run and checked (200 writes = 200 rows). New guide `deploy/test-pc/REAL-CHAIN-TEST.md`: manual end-to-end test on the REAL frontend/middleware/proxy with the VM taking the PC's place on t3 (proxy t3 unchanged: it accepts `backend.t3` from any address; real PC kept out by one temporary unsaved DROP on the proxy; new controller.py + telegram_relay.py on the proxy with backups). Nothing run on the servers | `lockdown.py`, `DEMO.md`, `deploy/test-pc/REAL-CHAIN-TEST.md` | none |
| ~04:50 | **All KVM VMs deleted on the laptop** (user's request): the 6 old Sentinel lab VMs, mdb-poc-server/client, their disks, the old lab disks, the 26.04 installer ISO in the libvirt pool, and the 7 lab/POC networks (only libvirt `default` kept). Lab code/docs stay in `~/sentinel-lab-archive`. **New VM `test-pc`** (Ubuntu 26.04 from the local cloud image, 2 CPU / 2 GB / 20 GB, libvirt default network): MariaDB + test backend + new Sentinel agent with lockdown; real controller on the laptop (Docker, 192.168.122.1:9000). Real-reboot test passed: Detach -> VM rebooted, back in ~17 s, still locked; a hard power-off also kept the lock; start without key refused; restore -> still locked; admin key -> unlocked. Note: a VM's first reboot after virt-install powers it off (install-phase setting), later reboots restart. Manual guide `deploy/test-pc/MANUAL-TEST.md`, quick script `deploy/test-pc/testpc.sh` | `deploy/test-pc/` | none (laptop) |
| ~04:20 | **New Detach flow, part 2 (laptop only, NOT on any server).** Test now uses the REAL controller (Detach = the Telegram button's `/api/isolate` call with the relay token; release = resolve + `/api/release`); only Telegram is replaced by a log. Full flow passed: PC rebooted ~8 s after Detach, controller "backend ISOLATED", restore -> connected but DB still locked, admin key -> unlocked. Controller now remembers `db_locked` (set from the PC's pull acknowledgement / db_locked message, cleared by db_unlocked), shows it in `/api/state`, and the "connected again" Telegram message says *database is still LOCKED, unlock with ./sentinel unlock-db* in place of "Everything is back to normal". Detach message lists the PC's lockdown step. New CLI: `./sentinel db-status`, `./sentinel unlock-db` (key typed hidden, sent over SSH stdin; untested on the real PC, nothing installed there) | `controller.py`, `telegram_relay.py`, `sentinel`, `tests/test_render_all.py`, `deploy/pc-sim/` (fake_relay.py replaces fake_controller.py) | none (laptop) |
| ~04:10 | Attacks since 22 Dec 18:00 IST: 29 IPs. 24 Suricata (Vite) attackers already auto-banned. The 5 direct scanners of PC / proxy (not auto-banned: scans) banned by hand in fail2ban `recidive` (7 days) on all 4. 6 attacker ranges added to the frontend `tempban` for 10 days (expire 2027-01-02 04:10 UTC). Backup `/root/tempban-before-12-23.txt`. Live only: re-apply after a reboot with the script | `deploy/uat/firewall/frontend-tempban.sh` | all 4 (bans), frontend (ranges) |

## 2026-12-22
| Time (UTC) | Change | Files | Servers |
|---|---|---|---|
| ~12:20 | **New Detach flow, part 1 (PC database lockdown), built + tested on the laptop only, NOT on any server.** On Detach the PC, after deleting t3: stops the backend then MariaDB (clean shutdown), locks both (systemd drop-in `zz-sentinel-lock.conf` + flag `/var/lib/sentinel/db-locked`, disabled), waits until they have really stopped, then reboots (skips the reboot if a service won't stop: still cut + locked). After the reboot: lock enforced, no second reboot; watchdog re-locks anything started without the key (reported once per 10 min). `./sentinel restore` does NOT unlock; only `python3 -m sentinel.lockdown unlock` with the admin key (PBKDF2 hash stored, wrong keys slowed + reported). Telegram: db_locked / db_start_blocked / db_unlock_refused / db_unlocked. Test: Docker copy of the PC (`deploy/pc-sim/sim.sh`) with MariaDB + test backend; Detach under non-stop writes: reboot 6 s after Detach, 465 committed = 465 rows, CHECK TABLE OK, no crash recovery; start without key refused by systemd; wrong key refused; right key unlocked + backend answered. Bugs found and fixed in the test: `systemctl mask` can't lock units in /etc/systemd/system; drop-in dir must be `<unit>.service.d`; watchdog message spam | `lockdown.py` (new), `isolation_agent.py`, `alerts.py`, `telegram_relay.py`, `tests/test_render_all.py`, `deploy/pc-sim/` | none (laptop) |
| ~06:00 | **Show trail button removed from every alert** (`/trail <ip>` command still works). **Never-ban list** extended with the servers' DNS resolvers 8.8.8.8, 8.8.4.4, 1.1.1.1, 192.0.2.53, 192.0.2.54 and Frappe Cloud 192.0.2.70 (`SAFE_IPS`): banning them would break the site. Only in the proxy controller config (middleware never holds it). Backup `/root/sentinel-before-safeips.tgz` | `telegram_relay.py`, `make_uat.py` | proxy |
| ~04:20 | Frontend `tempban` ranges set to 10 days (expire 2027-01-01 04:20): `192.0.2.128/17` extended (was expiring 12-22 ~16:30), `192.0.2.160/24` and `192.0.2.192/22` added (today's Vite exploit wave, VPN exit networks). Backup `/root/tempban-before-10d.txt`. Live only, re-apply after a reboot with the script | `deploy/uat/firewall/frontend-tempban.sh` | frontend |
| ~05:10 installed | **Telegram relay bug fix (critical).** Since the 12-21 install, every attack alert that is not an "inside" alert (Suricata, scans, core-scan) crashed the relay (`UnboundLocalError: what`: a local variable in the blind-spot message hid the `what()` helper) and was NOT delivered: 20 alerts lost 12-21 11:03 -> 12-22 03:55 UTC (incl. the MVPower DVR attack). Ban, inside, blind-spot messages were not affected. Renamed the variable; new `tests/test_render_all.py` renders all 144 message variants (fixed: 0 fail, live: 51 fail) | `src/sentinel/telegram_relay.py`, `tests/test_render_all.py` | proxy |
| ~05:10 installed (proxy, PC) | Core-scan detector ignores UDP replies (source port 53/123/443/853/5353, or to a port >= 1024). 8.8.8.8's DNS replies to the PC were reported as a "direct scan" (false alarm; never ban 8.8.8.8). Real UDP scans of well-known ports still alert (tested) | `src/sentinel/ids_agent.py` | proxy, PC (copy to all 4) |

## 2026-12-21

### Installed on all 4 servers (live code verified identical to src/sentinel/ by sha256)
| Time (UTC) | Change | Files | Servers |
|---|---|---|---|
| ~10:51 | Host watch: logins, account changes, security files, malware / miners, reverse shells, hacker tools, new outbound connections, new listening ports, data upload volume, heartbeat | `src/sentinel/hostwatch.py` (new), `ids_agent.py`, `alerts.py`, `controller.py`, `telegram_relay.py`, `deploy/uat/make_uat.py` | all 4 |
| ~10:51 | Outbound scan detection (a server scanning others) on every card; direct scans of the proxy / PC public card | `ids_agent.py` | all 4 (core scan: proxy, PC) |
| ~10:51 | Middleware also watches `ipsec-t1` | `make_uat.py` | middleware |
| ~10:51 | Automatic cut for case 3 (`always_cut`): a scan arriving at the proxy/PC from a tunnel, or the middleware/proxy/PC itself scanning. t1 is never cut | `controller.py`, `make_uat.py` | proxy (controller) |
| ~10:51 | Heartbeats every 30 s; Telegram "blind spot" when an agent is silent > 2 min or Suricata / fail2ban stop (muted while cut) | `hostwatch.py`, `controller.py`, `telegram_relay.py` | all 4 |
| ~10:51 | Middleware forwarder also passes `POST /api/heartbeat` and `/api/health` from the frontend | `deploy/uat/nginx/middleware-sentinel-alerts.conf` | middleware |
| ~10:53 | Fix: proxy config must be `640 root:sentinel` (controller and relay crashed with 600 for ~5 min) | UAT-SETUP.md | proxy |
| ~10:55 | Login watch reads the systemd journal when /var/log/auth.log is missing | `hostwatch.py` | frontend |
| ~11:30 | Keep and resend: alerts the controller can't receive (tunnels cut) are saved and sent later, marked late; late alerts never cut | `alerts.py`, `controller.py`, `telegram_relay.py` | all 4 |
| ~11:30 | Host watch creates `/var/lib/sentinel` itself (missing on the frontend, so its baselines were never saved) | `hostwatch.py` | frontend |
| ~11:30 | Admin laptop addresses 192.0.2.11, 192.0.2.12, 192.0.2.13 in `never_ban` + host watch `admin_ips` | `make_uat.py` → `sentinel.json` | all 4 |
| ~12:35 | No more "new outbound connection" alerts for Ubuntu's own update jobs: trusted programs by exact path (snapd, apt http/https, fwupd) and trusted update hosts (Canonical / Ubuntu / snapcraft / fwupd + each server's apt mirrors, re-resolved) on ports 80/443. Known chain traffic (`known_out`: nginx to its tunnel neighbour / Frappe) set in the config instead of relying on learning. Triggered by incident `858d` (snapd update check, harmless). Backup `/root/sentinel-before-trusted.tgz` | `hostwatch.py`, `make_uat.py` | all 4 |
| ~12:06 | fail2ban `ignoreip` + the 3 office static IPs (sshd, recidive and every jail); config tested, reloaded, no bans lost. Backup `/root/jail.local.before-office-ips` | `deploy/uat/fail2ban/jail.local` | all 4 |
| ~11:35 | Telegram: no "📜 Show trail" button on alerts that have no IP (inside-the-server alerts) | `telegram_relay.py` | proxy (relay) |

### Laptop only (not on the servers)
- `sentinel`: `status` ignores the frontend's hand-made `tempban` rule. It stays live-only on purpose and must not
  go into rules.v4: its ipset is not recreated at boot.
- `deploy/uat/restore_all.sh`: `SSH_PASSWORDS=1` mode; the last step now checks **dev2** through the chain (it used
  to check dev1, which proves nothing about t2/t3).
- `deploy/uat/hostwatch_dryrun.py`: read-only pre-install check.
- `DEMO.md`: step 7 = case 2 (alert + button), step 8 = case 3 (automatic cut).
- `tools/make_public.py` (new, never published: it holds the real -> placeholder mapping). It builds the censored
  copy for GitHub in `~/ipsec-tripwire-public` (a clone of Sidd-hass/ipsec-tripwire) and refuses if anything real
  is left. Also catches IPs and names written as regexes (`192\.0\.2\.1`). Run it again after every change, then
  commit and push from that folder.

### Tests done
- Case 2 on the frontend (miner, reverse shell, scan of the middleware) → alerts with buttons, no cut.
- Case 3 (middleware scans the proxy) → automatic cut; restored with `./sentinel restore`; dev2 200 again.
- After the restore: t1/t2/t3 up; dev1, dev2 and the site 200; heartbeats from all 4.

### Incidents caused by our own work (safe to resolve)
- `72d1`: dev2 chain traffic looked "new". The network baseline finished learning while t2/t3 were cut.
- `2c18`: the Sentinel code/config files changed on all 4 during the two installs (tamper detection working).

### Backups on the servers
- `/root/sentinel-before-hostwatch.tgz`: before the host watch install.
- `/root/sentinel-before-spool.tgz`: before keep-and-resend.
- `/opt/sentinel/sentinel.old`: the previous code.
- Middleware: `/root/sentinel-alerts.conf.before-hostwatch`.
