# UAT: current state (checked on the servers 2026-12-25)

What is live right now, server by server, and what is still open. The step-by-step history is in
[../../UAT-SETUP.md](../../UAT-SETUP.md) and [../../CHANGELOG.md](../../CHANGELOG.md); this page is the snapshot.

## Picture

```
users ──internet──► frontend :80 ──t1──► middleware ──┬─ default (POS) ──► Frappe Cloud dev1  (/app + /desk blocked: 403)
                    (POS pages)                       └─ Host chain.middleware.internal ──t2──► proxy ──t3──► PC: site app-erp

testers ──internet──► PC 198.51.100.40 :80  (TEMPORARY, plain HTTP, the PC's own IP) ──► PC: site app-erp
```

- **dev2 is on-prem since 2026-12-24:** the PC runs Frappe v16 itself (site `app-erp`). Frappe Cloud dev2 is no longer used.
- **POS users still work against dev1** (Frappe Cloud) through frontend → t1 → middleware. Moving them to the PC is the
  "switch-over" (middleware default → chain), not done yet.

## Servers

| Server | OS / kernel | Listening (TCP) | Tunnels | Main services |
|---|---|---|---|---|
| frontend | Ubuntu 22.04.5 / 5.15.0-1116-kvm | 22, 80 (public) | t1 | nginx (POS + proxy to t1), strongSwan, Suricata, sentinel-ids, fail2ban |
| middleware | Ubuntu 22.04.5 / 5.15.0-191 | 22; 172.31.1.2:443 and :9000 (t1 only) | t1, t2 | nginx (dev1 / chain router, alert relay), strongSwan, sentinel-isolation, sentinel-ids, Suricata, fail2ban |
| proxy | Ubuntu 24.04.5 / 6.8.0-147 | 22, 9000 (controller, firewalled); 172.31.2.2:443 (t2 only) | t2, t3 | nginx (t2 → t3), controller, Telegram relay, strongSwan, sentinel-isolation, sentinel-ids, Suricata, fail2ban |
| PC | Ubuntu 22.04.5 / 5.15.0-208 | 22; 172.31.3.2:443 (t3); **198.51.100.40:80 (temporary)**; 9000 (socketio, all addresses, blocked by ufw); 127.0.0.1: 80, 8000, 3306, 11000, 13000 | t3 | nginx, MariaDB 10.6, supervisor (Frappe), strongSwan, sentinel-isolation, sentinel-ids, Suricata, fail2ban |

All tunnels are IPsec on UDP 443 (and 500). Every server knows only the next hop's **tunnel** address.

## nginx (repo copy = live, compared 2026-12-25)

| Server | Live file | Repo copy |
|---|---|---|
| frontend | `/etc/nginx/conf.d/app-pos.conf`, `/etc/nginx/app_proxy.inc` | `nginx/frontend-app-pos.conf`, `nginx/frontend-app_proxy.inc` |
| middleware | `/etc/nginx/conf.d/app.conf` (dev1 default with /app + /desk → 403; chain route) | `nginx/middleware-app-final.conf` |
| middleware | `/etc/nginx/conf.d/sentinel-alerts.conf` | `nginx/middleware-sentinel-alerts.conf` |
| proxy | `/etc/nginx/conf.d/proxy.conf` | `nginx/proxy-proxy.conf` |
| PC | `/etc/nginx/conf.d/backend.conf` (t3 → local Frappe, Host app-erp) | `nginx/pc-backend.conf` |
| PC | `/etc/nginx/conf.d/frappe-bench.conf` (Frappe, 127.0.0.1:80) | `frappe/nginx/frappe-bench.conf` |
| PC | `/etc/nginx/conf.d/public-temp.conf` + `/etc/nginx/app_public_proxy.inc` (TEMPORARY public) | `frappe/nginx/` |

## PC: Frappe

| Item | Value |
|---|---|
| Bench | `/home/frappe/frappe-bench`, user `frappe` (no password, **temporary NOPASSWD sudo** in `/etc/sudoers.d/90-frappe-temp`) |
| Stack | Python 3.14 (uv), Node 24, bench 5.32, MariaDB 10.6.23, Redis (bench's own) |
| Apps (pinned) | frappe 16.61.0, erpnext 16.61.0, hrms 16.60.1, india_compliance 16.11.2, builder 1.40.1, india_payroll 16.2.0, app_erp 0.0.1 (version-16), email_delivery_service 0.0.1 (main) |
| Site | `app-erp`: database restored from the dev1 backup of 2026-12-24 17:25 (49 users, 130 sales invoices); public/private files and the old `encryption_key` NOT restored yet |
| Processes | supervisor (systemd `supervisor.service`) runs 7 programs as frappe: web (gunicorn 127.0.0.1:8000), socketio (:9000), short + long worker, scheduler, redis cache (13000) + queue (11000). Config `frappe/supervisor/frappe-bench.conf` |
| Restart | as root: `supervisorctl restart all` (never `bench setup production/nginx/supervisor` or `sudo bench`) |
| Access | public (temporary): `http://198.51.100.40`; by SSH tunnel: `ssh -N -L 8080:127.0.0.1:80 pc` + laptop `/etc/hosts` `127.0.0.1 app-erp` → `http://app-erp:8080` |

## PC: firewall (ufw, default deny incoming)

| Rule | Why |
|---|---|
| 22/tcp (v4 + v6) | SSH |
| 1500,1501/tcp "hosting-panel" (v4 + v6) | existing, owner unknown (not touched) |
| `172.31.3.2 443/tcp on ipsec-t3` | the chain (t3) |
| `198.51.100.40 80/tcp on ens3` | **TEMPORARY** public site (added 2026-12-24) |

## Kill switch on the PC (installed + Detach-tested 2026-12-25)

Detach (Telegram, admins only) → the PC deletes t3, stops **nginx → supervisor (Frappe) → MariaDB**, locks them,
reboots, comes back still locked. While locked a watchdog also stops any process of the `frappe` / `mysql` users
started by hand. Back: `./sentinel restore` (T2 + T3 keys, laptop), then `lockdown unlock` (admin key, PC).
Details: [pc-lockdown/README.md](pc-lockdown/README.md).

## Code versions

| Server | Sentinel code |
|---|---|
| PC | = repo (`src/sentinel`, incl. lockdown process guard) |
| proxy | from 12-22/12-23: older `alerts`, `hostwatch`, `isolation_agent` (repo has newer lines; not needed for the proxy's role today) |
| frontend, middleware | from 12-21: repo is newer in every module (mostly Telegram relay, which does not run there). Update when convenient |

## Open items (security discussion)

| # | Issue | Fix | Downtime |
|---|---|---|---|
| 1 | PC supervisor config is a symlink into frappe's home (frappe-writable; supervisord is root) | root-owned copy instead of the symlink | none |
| 2 | frappe's temporary NOPASSWD sudo | `rm /etc/sudoers.d/90-frappe-temp` | none |
| 3 | socketio on `*:9000` (ufw blocks it) | unix socket (`FRAPPE_SOCKETIO_UDS`) + nginx upstream | seconds |
| 4 | PC public site is plain HTTP on the PC's own IP | frontend + domain + HTTPS, then remove `public-temp.conf` and its ufw rule | short |
| 5 | Frappe sees every user as 127.0.0.1 | `frappe-bench.conf`: `X-Forwarded-For $proxy_add_x_forwarded_for`; frontend: overwrite XFF with `$remote_addr` | nginx reload |
| 6 | `frappe-bench.conf` owned by frappe | `chown root:root`, 644 | none |
| 7 | app-erp files + `encryption_key` not restored | download files / private files / site config from the same backup | — |
| 8 | Outgoing email from the PC would reveal its IP in mail headers | send through a mail provider / relay | — |
| 9 | No backups of app-erp off the PC | scheduled backup + copy off-site | — |
