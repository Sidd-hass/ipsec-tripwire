# Sentinel UAT change log
Every change made to the servers is made in this folder first (code, config, docs), then installed. This file
records what changed, why, and what is live. Details: UAT-SETUP.md §15 and §16.

## 2026-12-22
| Time (UTC) | Change | Files | Servers |
|---|---|---|---|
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
