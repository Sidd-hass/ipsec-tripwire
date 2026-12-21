# Sentinel UAT change log
Every change made to the servers is made in this folder first (code, config, docs), then installed. This file
records what changed, why, and what is live. Details: UAT-SETUP.md §15 and §16.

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
