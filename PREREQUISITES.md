# Sentinel: production deployment prerequisites

Status: **waiting for approval.** Nothing below has been done on the servers yet.
Everything here is what must be ready, decided, or checked **before** the first change is made.

---

## 1. Target architecture

```
 users ── HTTPS (TCP 443) ──► FRONTEND  203.0.113.10   public site + nginx + IDS
                                  ║ t1  IPsec, UDP 443   (the gateway dials up; never cut)
                              GATEWAY   203.0.113.20   (today: "middleware")
                                  ║ t2  IPsec, UDP 443   (the proxy dials up)    ← kill point
                               PROXY    198.51.100.30
                                  ║ t3  IPsec, UDP 443   (the backend dials up)  ← kill point
                              BACKEND   198.51.100.40      (today: "PC")
```

| Rule | How |
|---|---|
| 443 only | Users → frontend: TCP 443. Between servers: the IPsec tunnels on **UDP 443**. App traffic inside the tunnels: TCP 443 (HTTPS). |
| Apps and firewalls never name another server's IP | Each tunnel has its own virtual card (`ipsec-t1`, `ipsec-t2`, `ipsec-t3`) with tunnel-only addresses. nginx upstreams and firewall rules use only these. |
| The gateway never knows the proxy or backend | The server lower in the chain dials up. Only the dialler holds the other's IP, in its tunnel config. The dialled side accepts any address with the right certificate. |
| Kill switch | t2 and t3 are broken: config and keys deleted, sessions ended, firewall drop, 503 at once. Restore **by hand only**. |
| No central controller | Each server's agent decides and cuts its own tunnels. Telegram is the only shared channel (outbound HTTPS only). |

Tunnel-only addresses (proposal; any unused private range works):

| Tunnel | Upper end | Lower end | Next-hop entry in the upper server's nginx |
|---|---|---|---|
| t1 | frontend 172.31.1.1 | gateway 172.31.1.2 | `proxy_pass https://172.31.1.2:443;` |
| t2 | gateway 172.31.2.1 | proxy 172.31.2.2 | `proxy_pass https://172.31.2.2:443;` |
| t3 | proxy 172.31.3.1 | backend 172.31.3.2 | `proxy_pass https://172.31.3.2:443;` |

---

## 2. What the servers look like today (read-only check, 2026-12-17)

| Role | Server | OS | CPU / RAM | Listening | Firewall | Notes |
|---|---|---|---|---|---|---|
| Frontend | 203.0.113.10 | Ubuntu 22.04 | 2 / 3.8 GB | 22, 80 (nginx) | none | nginx → middleware:80 (`/etc/nginx/conf.d/app-pos.conf`, `app_proxy.inc`) |
| Gateway | 203.0.113.20 | Ubuntu 22.04 | 2 / 1.9 GB | 22, 80 (nginx) | ufw inactive | nginx → `https://app-dev1.example.com` (`/etc/nginx/conf.d/app.conf`). **Reachable directly from the internet, bypassing the frontend.** |
| Proxy | 198.51.100.30 | Ubuntu 24.04 | 4 / 7.8 GB | 22 | ufw inactive | idle |
| Backend | 198.51.100.40 | Ubuntu 22.04 | 4 / 7.7 GB | 22 | ufw active | idle; hosting-panel panel; an SSH key limited to logins from 192.0.2.50 / 192.0.2.51 |

Everything is plain HTTP today. All four allow root login with a password (50k–75k failed attempts per week).

---

## 3. Decisions and approvals needed

- [ ] **Approval to start**, with a maintenance window for the cutover (step 9, phase 5).
- [ ] **Frappe Cloud.** Today the real app is on Frappe Cloud, which anyone can reach directly, so the kill switch can't protect it. Choose one:
  - (a) restrict the Frappe Cloud site to requests from the backend's IP only (check whether your plan allows it), or
  - (b) run Frappe/ERPNext on the backend server itself, or
  - (c) accept the bypass for now, documented as a known gap.
- [ ] **UDP 443 between the servers.** Confirm that each provider allows it (step 5).
- [ ] **Certificates for the tunnels** (recommended) rather than shared keys. Who keeps the private CA? It must stay **off** the servers, for example on the admin laptop, encrypted.
- [ ] **The public domain** for the frontend, so it can get a Let's Encrypt certificate.
- [ ] **The PC's outside SSH key** (192.0.2.50 / 192.0.2.51): who owns it? Keep it or remove it?
- [ ] **hosting-panel on the PC**: is it still needed? (It is another login surface on the backend.)
- [ ] **Who may press Detach**: the Telegram user IDs of the admins.

---

## 4. Access and accounts (you)

- [ ] **Change the root passwords** that were shared in chat.
- [ ] On each server: a **non-root sudo user with an SSH key**. Then turn off password logins and root logins (`PasswordAuthentication no`, `PermitRootLogin no`).
- [ ] A list of **admin IPs** allowed to SSH in (your office or home, or a VPN).
- [ ] **Provider panel access for all four servers**, including the **web console / VNC**. This is the way back in if a firewall rule locks SSH out. Test it on each server before starting.
- [ ] **A snapshot or backup** of each server from the provider panel, taken right before starting.

## 5. Network checks per provider

- [ ] **UDP 443 in and out** is allowed by the provider's network on all four servers. Test before deploying, from each server pair: run `nc -u -l 443` on one side and `echo test | nc -u <ip> 443` on the other.
- [ ] Does each provider have a **panel firewall** (outside the server)? If yes, the neighbour allow-lists live there:

  | Server | Panel firewall: allow in |
  |---|---|
  | Frontend | TCP 443 (and 80) from anyone; UDP 443 from the gateway; SSH from admin IPs |
  | Gateway | UDP 443 from the proxy; SSH from admin IPs |
  | Proxy | UDP 443 from the backend; SSH from admin IPs |
  | Backend | SSH from admin IPs only (it only dials out) |

- [ ] **Outbound** from each server: UDP 443 (to dial the next server up), TCP 443 to Telegram (its published ranges at core.telegram.org/resources/cidr.txt; `api.telegram.org` is in `149.154.160.0/20`), DNS, and time sync (NTP). Package updates are opened only while updating.
- [ ] **MTU check** across the tunnels (IPsec adds about 60–80 bytes). If large requests hang, nginx or the tunnel cards need a lower MTU.

## 6. Software per server

| Server | Install | Check |
|---|---|---|
| all | `strongswan-swanctl`, `charon-systemd`, `nftables`, `conntrack`, `python3` | `modprobe xfrm_interface` works (per-tunnel cards). Ubuntu 22.04 ships strongSwan 5.9.5 and 24.04 ships 5.9.13; both support per-tunnel cards. The lab ran 6.0.4, so the config is re-tested on 5.9 first (step 8). |
| all | remove or disable **ufw** (the PC has it active) so it doesn't fight nftables | `ufw status` = inactive |
| frontend | `nginx` (present), `suricata`, `certbot` | 3.8 GB RAM is enough for Suricata |
| gateway | `nginx` (present) | 1.9 GB RAM: no Suricata here; the Python IDS agent only |
| proxy | `nginx` | — |
| backend | `nginx`, plus Frappe/ERPNext and MariaDB if option 3(b) is chosen | 4 CPU / 7.7 GB is enough for ERPNext |

## 7. Certificates

- [ ] **Private CA**, created on the admin laptop and never copied to a server.
- [ ] **One tunnel certificate per server** (IKE identity, e.g. `gateway.sentinel`). Each server holds only its own key plus the CA certificate.
- [ ] **Internal HTTPS certificates** for the tunnel addresses (`172.31.1.2`, `172.31.2.2`, `172.31.3.2`), so the hops inside the tunnels are TLS on 443 too.
- [ ] **Public certificate** for the frontend domain (Let's Encrypt).
- [ ] An encrypted, **offline copy of the tunnel configs**: the manual restore after a Detach uses it.

## 8. Telegram and kill switch

- [ ] A **private channel**. Its admins are you and the bots.
- [ ] **Four bots** in @BotFather: frontend (alerts only, its commands ignored), gateway, proxy, backend. All four are admins of the channel with "post messages". Tokens are kept per server, mode 600.
- [ ] **Revoke the old bot token** hard-coded in `~/zero-trust-lab/secops/killswitch.sh`.
- [ ] Code work, done and tested in the lab first:
  - [ ] agents without a controller (each server decides and cuts its own tunnels, and reads its own bot);
  - [ ] certificate authentication for the tunnels (instead of shared keys);
  - [ ] UDP 443 for strongSwan (`charon.port`, `charon.port_nat_t`, forced UDP encapsulation);
  - [ ] HTTPS inside the tunnels;
  - [ ] a version of the manual restore for real servers;
  - [ ] a lab test on Ubuntu 22.04 with strongSwan 5.9.

## 9. Deployment order (once approved)

| Phase | What | Rollback |
|---|---|---|
| 0 | Hardening on all four (section 4); snapshots | — |
| 1 | Firewalls: default drop with the allowed ports only. **Keep SSH from admin IPs open first.** Close the gateway's public port 80 last, after phase 5. | provider console |
| 2 | Tunnels from the bottom up: t3 (backend dials proxy), t2 (proxy dials gateway), t1 (gateway dials frontend). Check each with `swanctl --list-sas`. | delete the tunnel files; nothing else depends on them yet |
| 3 | nginx chain over the tunnel addresses, built **alongside** the current path. The frontend still serves users the old way. | not in use yet |
| 4 | Agents + Telegram. Level 1 / 2 / 3 drills and a Detach + manual restore drill. | stop the agents |
| 5 | **Cutover** in the maintenance window: the frontend's nginx `upstream` switches to `172.31.1.2:443`, then the gateway's public port 80 is closed. | switch the upstream back (keep the old config file) |
| 6 | Clean-up: remove the old plain-HTTP path, `X-Forwarded-Proto http` and `proxy_cookie_flags nosecure` from the middleware config. | — |

## 10. Acceptance checks

- [ ] Normal user requests work end to end, including `/socket.io` (WebSockets), file upload and download, and login cookies.
- [ ] From the internet, only the frontend answers on TCP 443. The gateway, proxy and backend answer on nothing except UDP 443 (tunnel) and SSH from admin IPs.
- [ ] `grep` for the other servers' real IPs in each server's nginx, app config and firewall: **zero hits** (only the dialler's tunnel config has one).
- [ ] Level 1: attacker banned + alert, no cut. Level 2: Detach button cuts. Level 3: a core alarm cuts by itself.
- [ ] After a Detach: API 503, website up, t2/t3 configs gone on all three servers, no live sessions.
- [ ] Manual restore brings everything back; nothing restores itself.

## 11. Known limits

- Public IPs are visible on the internet anyway. The rules above stop a **hacked server** from revealing its neighbours; they can't make an IP secret.
- While a tunnel is connected, the dialled server's live session shows the dialler's IP (it's where the encrypted packets come from). It is gone after a cut.
- There is no "pull the cable" layer, since we don't own the host machines (unless a provider API can block or power off a server).
- Frappe Cloud stays reachable directly unless decision 3 is (a) or (b).
