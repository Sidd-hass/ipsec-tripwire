# Sentinel: UAT deployment

> **About the addresses in this repo:** every server IP, hostname and site name here is a placeholder:
> RFC 5737 documentation ranges and `example.com`. Frontend `203.0.113.10`, middleware (gateway) `203.0.113.20`,
> proxy `198.51.100.30`, backend (PC) `198.51.100.40`, apps `app-dev1/app-dev2.example.com`. Replace them with
> your own before deploying. Secrets (tunnel keys, Telegram token, admin token) are never in the repo:
> `make_uat.py` generates them into `build/`, which is git-ignored.


Sentinel protects the UAT chain with chained IPsec tunnels, an IDS on every server, Telegram alerts,
and a kill switch that cuts the core off on demand.

```
users ─► frontend ─► MIDDLEWARE ══t2══ PROXY ══t3══ PC ─► Frappe Cloud
                      (gateway)         (controller)  (main backend)
```

| Document | What it covers |
|---|---|
| [UAT-SETUP.md](UAT-SETUP.md) | Everything that was set up on the UAT servers, step by step: tunnels, firewalls, the nginx chain, alerts, the kill switch, restore and checks |
| [PREREQUISITES.md](PREREQUISITES.md) | Checklist for the production deployment |
| [DEMO.md](DEMO.md) | Demo script for showing the setup: what to run where, and the expected result |

## Layout
| Path | Purpose |
|---|---|
| `src/sentinel/` | Agents and services that run on the servers: `controller`, `telegram_relay`, `isolation_agent` (kill switch), `ids_agent` (Suricata + tunnel scan detector), `alerts`, `common` |
| `./sentinel` | Admin CLI on the laptop: `status` (everything at a glance), `incidents`, `resolve`, `check`, `investigate`, `restore`, `ssh` |
| `deploy/uat/make_uat.py` | Builds the per-server bundle in `build/uat/` (configs, systemd units, code copy, restore scripts) |
| `deploy/uat/restore_all.sh` | Reconnects the chain after a Detach (in the safe order) |
| `deploy/uat/check_all.sh` | Read-only health check of all UAT servers |
| `deploy/uat/setup_t1.sh` | Builds tunnel t1 (frontend ⇄ middleware): strongSwan, cards, configs |
| `deploy/uat/nginx/`, `deploy/uat/fail2ban/` | nginx and fail2ban files per server |

`build/` holds the secrets, the Telegram token and the restore scripts (which contain server IPs). It is
git-ignored and must never be committed. Keep it backed up privately: `make_uat.py` reuses
`build/uat/secrets.json`.

The KVM demo lab that this design came from is archived outside the repo, in `~/sentinel-lab-archive/`.
