# Sentinel UAT: tunnel chain setup (as built, 2026-12-18)

> **Current state (2026-12-25):** see [deploy/uat/CURRENT-STATE.md](deploy/uat/CURRENT-STATE.md). Since 2026-12-24 the PC runs Frappe v16 itself (site `app-erp`); the Frappe Cloud dev2 mentioned below is no longer used, and the PC's lock covers nginx + the Frappe app + MariaDB.


This is what was run on the UAT servers, in order, so the setup can be checked or rebuilt.
Everything was done by hand on each server as root. The tunnel keys are not in this file: they
are kept only in the admin's password manager.

## Result

```
users ─► FRONTEND 203.0.113.10 ─(public port 80, unchanged)─► MIDDLEWARE 203.0.113.20
                                                                    ║ t2  IPsec, UDP 443 (the proxy dials)
                                                                    ▼  http://172.31.2.2:443
                                                                  PROXY 198.51.100.30
                                                                    ║ t3  IPsec, UDP 443 (the PC dials)
                                                                    ▼  http://172.31.3.2:443
                                                                  PC 198.51.100.40 ─HTTPS─► app-dev1.example.com
```

| Server | Hostname | OS | Public card | Tunnel cards and addresses |
|---|---|---|---|---|
| Middleware (gateway) | `middleware-host` | Ubuntu 22.04 | `enp6s18` | `ipsec-t2` 172.31.2.1 |
| Proxy | `proxy-host` | Ubuntu 24.04 | `eth0` | `ipsec-t2` 172.31.2.2, `ipsec-t3` 172.31.3.1 |
| PC (main backend) | `backend-host` | Ubuntu 22.04 | `ens3` | `ipsec-t3` 172.31.3.2 |

The rules carried over from the lab:
- The lower server dials up: the proxy dials the middleware, the PC dials the proxy.
- The server being dialled accepts `remote_addrs = %any`. So the middleware holds no proxy or PC IP in
  any file or firewall rule (checked with `grep -rE '198\.51\.100\.30|198\.51\.100\.40' /etc` → nothing).
- One key per tunnel.
- Apps only use the tunnel-only addresses (172.31.x.x).

Production choices:
- Everything is on port 443: the tunnels use UDP 443, and the app hops inside them use TCP 443.
- No TLS certificates inside the tunnels for now: plain HTTP on port 443, encrypted by IPsec.
- The frontend and the frontend ⇄ middleware tunnel (t1) are not part of this phase.

---

## 1. Checks and backups (all three)

```bash
mkdir -p /root/backup-$(date +%F) && cp -a /etc/nginx /etc/ufw /root/backup-$(date +%F)/ 2>/dev/null
ip route | grep 172.31 ; ss -ulpn | grep ':443 '          # both empty = no clash
dpkg -l | grep -E 'nginx|apache2' ; nginx -v
```
Found:
- middleware: nginx 1.30.9 from nginx.org;
- proxy: nginx 1.24 (Ubuntu), installed but inactive;
- PC: no nginx.

## 2. nginx on the PC, same build as the middleware

The PC first got Ubuntu's 1.18. That version lacks `proxy_cookie_flags`, so it was replaced with
nginx.org's build, matching the middleware.

```bash
systemctl stop nginx
apt purge -y nginx nginx-common nginx-core 'libnginx-mod-*' && apt autoremove -y
apt install -y curl gnupg2 ca-certificates lsb-release ubuntu-keyring
curl -fsSL https://nginx.org/keys/nginx_signing.key | gpg --dearmor -o /usr/share/keyrings/nginx-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/nginx-archive-keyring.gpg] http://nginx.org/packages/ubuntu jammy nginx" > /etc/apt/sources.list.d/nginx.list
printf 'Package: *\nPin: origin nginx.org\nPin: release o=nginx\nPin-Priority: 900\n' > /etc/apt/preferences.d/99nginx
apt update && apt install -y nginx=1.30.9-1~jammy
rm -f /etc/nginx/conf.d/default.conf
systemctl enable --now nginx
```

## 3. strongSwan (all three)

```bash
apt install -y --no-install-recommends charon-systemd strongswan-swanctl libstrongswan-standard-plugins
modprobe xfrm_interface && echo xfrm_interface > /etc/modules-load.d/xfrm.conf
systemctl enable --now strongswan
swanctl --list-algs | grep -E 'AES_GCM|ECP_384'      # both present
systemctl is-active strongswan-starter               # inactive

cat > /etc/strongswan.d/zz-sentinel.conf <<'EOF'
charon {
    port_nat_t = 443
    install_routes = no
}
EOF
systemctl restart strongswan
ss -ulpn | grep charon                               # :443 and :500
```
On the proxy (24.04), `swanctl` prints `plugin '...': failed to load` lines for optional plugins that
were not installed. They are harmless; add `2>/dev/null` to hide them.

## 4. Tunnel keys

Generated once on the proxy, then saved in the password manager as T2 and T3. They were never written
to chat or to this repo.
```bash
echo "T2 = $(openssl rand -hex 32)" ; echo "T3 = $(openssl rand -hex 32)" ; # copy them, then: clear
```

## 5. Tunnel cards: `/etc/systemd/system/sentinel-xfrm.service`

The same unit on every server; only the `ExecStart` lines differ.
```ini
[Unit]
Description=Sentinel tunnel cards
After=network-online.target
Wants=network-online.target
Before=strongswan.service nginx.service
[Service]
Type=oneshot
RemainAfterExit=yes
# --- per server, see below ---
[Install]
WantedBy=multi-user.target
```
| Server | ExecStart lines |
|---|---|
| Middleware | `-/sbin/ip link del ipsec-t2` · `/sbin/ip link add ipsec-t2 type xfrm dev enp6s18 if_id 2` · `/sbin/ip addr add 172.31.2.1 peer 172.31.2.2/32 dev ipsec-t2` · `/sbin/ip link set ipsec-t2 mtu 1400 up` |
| Proxy | the same for `ipsec-t2` (dev `eth0`, `172.31.2.2 peer 172.31.2.1/32`, if_id 2), then for `ipsec-t3` (dev `eth0`, `172.31.3.1 peer 172.31.3.2/32`, if_id 3) |
| PC | `ipsec-t3` (dev `ens3`, `172.31.3.2 peer 172.31.3.1/32`, if_id 3) |

```bash
systemctl daemon-reload && systemctl enable --now sentinel-xfrm
ip -br addr | grep ipsec            # state UNKNOWN is normal for these cards
echo 'net.ipv4.ip_nonlocal_bind = 1' > /etc/sysctl.d/90-sentinel.conf && sysctl --system >/dev/null
```
`ip_nonlocal_bind` lets nginx start even if it starts before the tunnel cards exist. The middleware
and PC print `Invalid argument` for `accept_source_route` and `promote_secondaries`. Those come from
the provider's own sysctl files, not from this step; review them during hardening.

## 6. Tunnel configs: `/etc/swanctl/conf.d/tN.conf` (permissions 600)

Each file was written with `read -rsp "T2 key: " K` followed by a heredoc using `secret = 0x$K`, so
the key never showed on screen or in shell history. Then: `unset K; swanctl --load-all`.
Order: the middleware first, then the proxy, then the PC.

Shared by every file: `version = 2`, `encap = yes`, `proposals = aes256gcm16-prfsha384-ecp384`,
`esp_proposals = aes256gcm16-ecp384`, `dpd_delay = 30s`, `auth = psk` on both sides.

| File | local_addrs | remote_addrs | ports | ids (local / remote) | ts (local / remote) | if_id | actions |
|---|---|---|---|---|---|---|---|
| middleware `t2.conf` | 203.0.113.20 | `%any` | (none) | gateway.t2 / proxy.t2 | 172.31.2.1 / 172.31.2.2 | 2 | start none, dpd clear, close none |
| proxy `t2.conf` | 198.51.100.30 | 203.0.113.20 | `remote_port = 443`, `local_port = 443` | proxy.t2 / gateway.t2 | 172.31.2.2 / 172.31.2.1 | 2 | start start, dpd restart, close start, `keyingtries = 0` |
| proxy `t3.conf` | 198.51.100.30 | `%any` | (none) | proxy.t3 / backend.t3 | 172.31.3.1 / 172.31.3.2 | 3 | start none, dpd clear, close none |
| PC `t3.conf` | 198.51.100.40 | 198.51.100.30 | `remote_port = 443`, `local_port = 443` | backend.t3 / proxy.t3 | 172.31.3.2 / 172.31.3.1 | 3 | start start, dpd restart, close start, `keyingtries = 0` |

Secrets blocks: `ike-t2 { id-a = gateway.t2, id-b = proxy.t2, secret = 0x<T2> }` and
`ike-t3 { id-a = backend.t3, id-b = proxy.t3, secret = 0x<T3> }`.

### The `local_port` fix
The first version of the dialling side's config had only `remote_port = 443`. Both tunnels then hung in
`CONNECTING`, with `local ... [500] → remote ... [443]`. A server listening on its NAT-T port (443)
expects a 4-byte "non-ESP marker" on IKE packets. That marker is only added when the packet is sent
from the NAT-T socket, so packets sent from port 500 were dropped. The fix, applied on the dialling
sides only:
```bash
sed -i 's/^    remote_port = 443$/    remote_port = 443\n    local_port = 443/' /etc/swanctl/conf.d/t2.conf   # proxy
sed -i 's/^    remote_port = 443$/    remote_port = 443\n    local_port = 443/' /etc/swanctl/conf.d/t3.conf   # PC
swanctl --load-all ; swanctl --terminate --ike tN --force ; swanctl --initiate --child tN-child --timeout 15
```
After the fix: `ESTABLISHED`, `[443] ⇄ [443]`, child `INSTALLED, TUNNEL-in-UDP, ESP:AES_GCM_16-256`.

Checks:
- proxy: `ping 172.31.2.1` and `ping 172.31.3.2` answer;
- PC: `ping 172.31.3.1` answers;
- `ping 172.31.2.1` from the PC and `ping 172.31.3.2` from the middleware fail, by design.

## 7. Firewalls

### Middleware and proxy: iptables, saved with iptables-persistent (ufw removed, it was inactive)
Applied with a safety net: `iptables-save > /root/iptables.before` plus
`systemd-run --on-active=300 --unit=fw-rollback ...`, cancelled after checking.

The base rules, shared by both servers:
```
-P INPUT DROP ; -P FORWARD DROP
-A INPUT -i lo -j ACCEPT
-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A INPUT -m conntrack --ctstate INVALID -j DROP
-A INPUT -p tcp --dport 22 -j ACCEPT
-A INPUT -p udp --dport 443 -j ACCEPT
-A INPUT -i ipsec-t+ -p icmp --icmp-type echo-request -j ACCEPT
```
Extra rules per server:
- middleware: `-A INPUT -p tcp --dport 80 -j ACCEPT` (the frontend still uses it);
- proxy: `-A INPUT -i ipsec-t2 -d 172.31.2.2 -p tcp --dport 443 -j ACCEPT`.

IPv6 on both servers: loopback, established, ICMPv6 and port 22; everything else is dropped.

Make the rules survive a reboot:
`DEBIAN_FRONTEND=noninteractive apt install -y iptables-persistent && netfilter-persistent save`.

The proxy also has an empty legacy `nat` table (`iptables-legacy-save`). It's harmless.

### Frontend: iptables, saved with iptables-persistent
Rule files are in `deploy/uat/firewall/frontend.rules.v4` and `.v6`. Policy: INPUT and FORWARD drop. Allowed in:
- loopback and established traffic;
- TCP 22 (SSH);
- TCP 80 and 443 (website);
- UDP 443 (t1);
- DHCP replies;
- limited ping.

The two t1 leak guards are part of the v4 file. IPv6 allows loopback, established, ICMPv6, DHCPv6 replies, and
TCP 22, 80 and 443. It's applied with the same 5-minute rollback safety net as above.
**Applied 2026-12-18:** tested (new SSH login, pong through the frontend, ping through t1), saved with
`netfilter-persistent`, rollback timer removed, `nftables` service disabled.

### PC: not changed
The PC keeps its existing ufw: it allows 22, 80 and 443 (TCP and UDP), plus the hosting-panel ports
1500/1501. It wasn't touched because who uses ufw and hosting-panel there isn't known yet. The tunnel
needs no inbound rule on the PC, because the PC dials out.

## 8. nginx chain (plain HTTP on 443 inside the tunnels)

### PC: `/etc/nginx/conf.d/backend.conf`
```nginx
map $http_upgrade $connection_upgrade { default upgrade; '' ""; }
upstream frappe_cloud { server app-dev1.example.com:443; keepalive 16; }
server {
    listen 172.31.3.2:443;
    server_name backend.t3.internal;
    client_max_body_size 50m;
    location / {
        proxy_pass https://frappe_cloud;
        proxy_set_header Host app-dev1.example.com;
        proxy_ssl_server_name on;
        proxy_ssl_name app-dev1.example.com;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto http;
        proxy_cookie_flags ~ nosecure;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_read_timeout 120s;
        proxy_connect_timeout 30s;
    }
}
```
Test from the proxy: `curl -s http://172.31.3.2:443/api/method/ping` → `{"message":"pong"}`.

### Proxy: `/etc/nginx/conf.d/proxy.conf`
The stock `default.conf` (nginx welcome page on port 80) was moved to `/root/nginx-default.conf.bak`.
```nginx
map $http_upgrade $connection_upgrade { default upgrade; '' ""; }
upstream backend_t3 { server 172.31.3.2:443; keepalive 16; }
server {
    listen 172.31.2.2:443;
    server_name proxy.t2.internal;
    client_max_body_size 50m;
    location / {
        proxy_pass http://backend_t3;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_read_timeout 120s;
        proxy_connect_timeout 10s;
    }
}
```
Test from the middleware: `curl -s http://172.31.2.2:443/api/method/ping` → `{"message":"pong"}`.

### Middleware: `/etc/nginx/conf.d/app.conf` (the cutover)
The previous direct-to-Frappe Cloud version is saved at `/root/app.conf.before-tunnel`. The new version
is the same, except for these changes:
- the upstream is `proxy_t2 { server 172.31.2.2:443; keepalive 16; keepalive_requests 1000; keepalive_timeout 60s; }`;
- `proxy_pass http://proxy_t2;` and `proxy_set_header Host $host;`;
- the `proxy_ssl_*` lines were removed;
- `proxy_cookie_flags ~ nosecure;` and the X-Forwarded, Upgrade and timeout lines were kept.

Test from outside: `curl -s http://203.0.113.20/api/method/ping` → `{"message":"pong"}`. The
proxy's `swanctl --list-sas` packet counters go up with each request.

Rollback (middleware):
```bash
cp /root/app.conf.before-tunnel /etc/nginx/conf.d/app.conf && nginx -t && systemctl reload nginx
```

## 9. Alerts and kill switch (phase 2)

### Design
| Server | Runs | Notes |
|---|---|---|
| Proxy | controller (`:9000`), Telegram relay (`127.0.0.1:9300`), kill-switch agent (`127.0.0.1:9100`), IDS agent, Suricata | The controller is reachable **only through the tunnel cards**: iptables `-A INPUT -i ipsec-t+ -p tcp --dport 9000 -j ACCEPT`. |
| Middleware | IDS agent, Suricata, kill-switch agent in **pull mode** | Reaches the controller at `172.31.2.2:9000` through t2. No new inbound port. |
| PC | IDS agent, Suricata, kill-switch agent in **pull mode** | Reaches the controller at `172.31.3.1:9000` through t3. No new inbound port, **ufw untouched**. |

- **Mode `manual`:** nothing is cut automatically. Every alert at or above `high` reaches Telegram with
  **🔴 Detach backend / 📜 Show trail / ✅ Keep connected** buttons.
- **`/detach [reason]`** in the group cuts at any time. Only the Telegram IDs in `TELEGRAM_ADMIN_IDS` may detach.
- **Telegram can cut, never reconnect.** Reconnecting needs root on the proxy (admin token) and the tunnel keys.
- **Suricata watches only each server's public card.** Inside the tunnels everything is plain app traffic, so a
  user sending an attack string through the site can't make Sentinel cut the backend.
- **The tunnel scan detector (IDS agent) watches only the tunnel cards.** One of our own servers scanning another
  is the sign that it was taken over.
- **SSH brute-force alerts are off for now** (`auth_log` points to a path that doesn't exist). The public SSH ports
  get constant internet noise. Turn them back on once SSH is limited to admin IPs.
- **The Telegram bot is the lab bot, reused for now.** Only one relay may poll a bot. The lab relay on the laptop
  (`systemctl --user ... sentinel-telegram`) must stay stopped while UAT uses it; otherwise Telegram returns
  `Conflict` and a `/detach` can land on the lab.

### What Detach does
1. The controller marks the cut. The middleware and PC agents ask "should I be cut?" every 0.5 s over their
   tunnel. They acknowledge **first**, then shred their own `t2.conf` / `t3.conf`, unload the connection and
   key, and stop the tunnel.
2. Up to 3 s later (about 50 ms in practice), the proxy shreds its `t2.conf` + `t3.conf`, unloads them, stops
   both tunnels, blocks the tunnel addresses (`nft` table `inet sentinel_iso`) and drops open connections.
3. The middleware's nginx gets no answer, so users get **502**.
4. If a server can't reach the controller (outage, flood), **nothing is deleted**: a lost tunnel is reported
   as "tunnel down" and redialled, never treated as a cut.

Measured on 2026-12-18:
- the middleware and PC deleted their configs about 20 ms after the order;
- the API returned 502 from outside;
- no file on the middleware held another server's IP, before or after.

### Files (laptop)
| File | Purpose |
|---|---|
| `deploy/uat/make_uat.py` | Builds `build/uat/<server>/`: config (`sentinel.json`), systemd units, code copy, and the restore scripts. Secrets are generated once into `build/uat/secrets.json` and reused. |
| `deploy/uat/restore_all.sh` | Reconnects after a Detach (see below). |
| `deploy/uat/check_all.sh` | Read-only health check of all three servers, saved to `build/uat/check-<time>.txt`. |
| `build/` | **Never commit.** Secrets, the Telegram token, and the restore scripts (they contain the server IPs). |

### Install (as done)
1. On the laptop, build and copy. A second copy needs `proxy/*` so the files land *inside* `/root/sentinel-uat/`:
   ```bash
   python3 deploy/uat/make_uat.py
   cd build/uat
   scp -r proxy/* root@<proxy>:/root/sentinel-uat/      # same for middleware/* and pc/*
   scp ~/sentinel/build/uat/telegram.env root@<proxy>:/root/sentinel-uat/telegram.env
   ```
2. Install Suricata on all three. The values per server are below.
   ```bash
   apt install -y suricata
   sed -i "s/- interface: eth0/- interface: <card>/" /etc/suricata/suricata.yaml
   sed -i 's|HOME_NET: "\[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12\]"|HOME_NET: "[<own public IP>]"|' /etc/suricata/suricata.yaml
   # Ubuntu 22.04 only (middleware, PC): Suricata 6 reads rules from /etc/suricata/rules, but
   # suricata-update writes them to /var/lib/suricata/rules. Without this line it runs with NO rules.
   sed -i 's|^default-rule-path: .*|default-rule-path: /var/lib/suricata/rules|' /etc/suricata/suricata.yaml
   suricata-update && systemctl enable suricata && systemctl restart suricata
   grep "signatures processed" /var/log/suricata/suricata.log | tail -1    # about 53,000 signatures
   ```
   | Server | `<card>` | `<own public IP>` |
   |---|---|---|
   | Middleware | `enp6s18` | 203.0.113.20 |
   | Proxy | `eth0` (no change needed) | 198.51.100.30 |
   | PC | `ens3` | 198.51.100.40 |
3. Install Sentinel on the middleware and PC:
   ```bash
   cp -r opt/sentinel/sentinel /opt/sentinel/
   install -m 600 sentinel.json /etc/sentinel/sentinel.json
   cp systemd/*.service /etc/systemd/system/ && systemctl daemon-reload
   systemctl enable --now sentinel-isolation sentinel-ids
   ```
4. Install Sentinel on the proxy:
   ```bash
   apt install -y --no-install-recommends nftables conntrack     # keep the nftables SERVICE disabled
   useradd --system --no-create-home --shell /usr/sbin/nologin sentinel
   cp -r opt/sentinel/sentinel /opt/sentinel/
   install -m 640 -g sentinel sentinel.json /etc/sentinel/sentinel.json
   install -m 600 telegram.env admin.env /etc/sentinel/
   cp systemd/*.service /etc/systemd/system/ && systemctl daemon-reload
   iptables -A INPUT -i ipsec-t+ -p tcp --dport 9000 -j ACCEPT && netfilter-persistent save
   systemctl enable --now sentinel-isolation sentinel-controller sentinel-telegram sentinel-ids
   ```
   Keep the `nftables` boot service disabled: it would wipe the iptables rules at boot.
5. Send `/status` in the Telegram group. The answer should say the backend is **connected**.

`admin.env` (proxy, root only) holds the controller's admin token. It's used to resolve incidents and to
release the kill switch. The relay token in `sentinel.json` only allows reading the state and detaching.

### Restore after a Detach: one command on the laptop
```bash
bash deploy/uat/restore_all.sh       # asks the T2 and T3 keys once, then 3 root passwords
```
The keys and scripts go over SSH stdin, never to disk or a command line. The order matters:

| Step | Server | What happens |
|---|---|---|
| 1 | Middleware | rewrite `t2.conf` (it only waits to be dialled) |
| 2 | Proxy | resolve open incidents + **release first**, then rewrite `t2.conf` + `t3.conf` and dial t2 |
| 3 | PC | rewrite `t3.conf` and dial the proxy |
| 4 | Laptop | API check (`pong`) |

Why this order:
- **The proxy releases before its files come back.** While the state is still "cut", the kill switch's watchdog
  would see a live tunnel and delete the files again.
- **The PC goes last.** strongSwan does **not retry a dial that the other side refused** (it only retries
  timeouts). If the PC dials before the proxy has `t3.conf` back, t3 stays down until someone runs
  `swanctl --initiate --child t3-child` on the PC. That happened in the first test.

### Tests done (2026-12-18)
| Test | Result |
|---|---|
| Telegram relay alone on the bot | ✅ 0 `Conflict` after the lab relay was stopped |
| Test 1: the middleware scans the proxy through t2 | ✅ Telegram alert with Detach / Keep connected buttons, no cut |
| Detach (`/detach`) | ✅ 502 from outside; middleware and PC deleted their config in about 20 ms; the proxy cut t2 + t3 |
| Restore (`restore_all.sh`) | ✅ t2 + t3 up, `pong` |
| All services enabled at boot; saved firewall = live; `nftables` service disabled; `ip_nonlocal_bind` = 1 | ✅ (`check_all.sh`) |
| Middleware holds no proxy/PC IP in any file | ✅ |
| Files holding another server's IP while connected | only the proxy's `t2.conf` and the PC's `t3.conf` (needed by the tunnels), plus the proxy's `/root/.bash_history` from manual commands |
| Suricata rule path on the 22.04 servers | ✅ fixed: they first ran with **no rules** (0 alerts, about 60–100 MB). After pointing `default-rule-path` at `/var/lib/suricata/rules` and restarting Suricata only: 53,664 signatures, about 620 MB. The middleware has 881 MB of RAM left: keep an eye on it. |
| Proxy Suricata | ✅ 389 alerts in the first 45 min, all `medium`/`low` (block lists, Telegram DNS lookups): logged, none sent to Telegram |

## 10. fail2ban (all four servers, 2026-12-18)

Files: `deploy/uat/fail2ban/jail.local` and `deploy/uat/fail2ban/filter.d/nginx-badbots-sentinel.conf`.
- **Bans go into fail2ban's own nftables table** (`banaction = nftables-multiport`). They never change the iptables
  rules saved by iptables-persistent, nor the PC's ufw rules.
- **Never banned:** `127.0.0.1/8` and the tunnel addresses `172.31.0.0/16`. Add admin IPs to `ignoreip`.
- **Repeat offenders get longer bans:** 1 h, doubling up to 1 week (`bantime.increment`). `recidive` bans an IP
  on all ports for a week after 3 bans in a day.

| Jail | Frontend | Middleware | Proxy | PC |
|---|---|---|---|---|
| `sshd` (aggressive mode) | ✅ (`backend = systemd`) | ✅ | ✅ | ✅ |
| `recidive` | ✅ | ✅ | ✅ | ✅ |
| `nginx-badbots-sentinel` (scanner and attack-tool user agents, banned on the first request) | ✅ | ❌ never | — | — |
| `nginx-botsearch` (probes such as `/wp-login.php`, `/.env`) | ✅ | ❌ never | — | — |

- **Never enable web jails on the middleware.** All user requests reach it *from the frontend*, so one scanner
  passing through would get the frontend banned, and the whole site would go down.

Install on each server:
```bash
apt install -y fail2ban nftables                 # keep the nftables SERVICE disabled
install -m 644 jail.local /etc/fail2ban/jail.local
install -m 644 nginx-badbots-sentinel.conf /etc/fail2ban/filter.d/
fail2ban-client -t && systemctl enable fail2ban && systemctl restart fail2ban
fail2ban-client status                           # "Number of jail" = jails switched on, not bans
```

Frontend only:
- switch on the two nginx jails (`enabled = true`);
- in `[sshd]`, add `backend = systemd` (the frontend has no `/var/log/auth.log`; needs `python3-systemd`).

`nginx-bad-request` needs fail2ban 1.0 or newer, and Ubuntu 22.04 ships 0.11, so it stays off there.

To see bans: `fail2ban-client banned`, or `fail2ban-client status <jail>`.

## 11. Tunnel t1: frontend ⇄ middleware, and closing the middleware's port 80

**Before:** frontend nginx → `203.0.113.20:80`, plain HTTP on the public internet.
**After:** frontend nginx → `172.31.1.2:443` through IPsec t1. The middleware has no public web port.

| | Frontend | Middleware |
|---|---|---|
| Card | `ipsec-t1` dummy card with 172.31.1.1; IPsec in user space via TUN card `ipsec0` (Dirty Frag block kept) | `ipsec-t1` on `enp6s18`, 172.31.1.2 |
| `t1.conf` | waits to be dialled: `remote_addrs = %any`, no `local_addrs`, ids frontend.t1 / gateway.t1 | dials: `local_addrs = 203.0.113.20`, `remote_addrs = 203.0.113.10`, `remote_port = 443`, `local_port = 443`, `keyingtries = 0`, start / restart / start |
| Key | T1 (password manager) | T1 |
| Kill switch | t1 is **never cut**: the frontend and its POS pages stay up during a Detach | same |

**The frontend does IPsec in user space** (strongSwan `kernel-libipsec`). Three findings from 2026-12-18 led here:
1. Its kernel is `5.15.0-1113-kvm`, where `CONFIG_XFRM_INTERFACE` is not set, so it can't make xfrm cards.
2. That kernel is **not fixed for Dirty Frag** (CVE-2026-43284 in `esp4`/`esp6`, CVE-2026-43500 in `rxrpc`: a local
   root exploit). `/etc/modprobe.d/dirtyfrag.conf` blocks `esp4`, `esp6`, `xfrm_user`, `xfrm_algo` and `rxrpc`.
   **This block stays.** Lifting it would reopen the exploit, and Ubuntu 22.04 doesn't limit unprivileged
   namespaces.
3. Without `xfrm_user`, kernel IPsec can't work: charon fails with `unable to create netlink socket` and
   `unmet dependency: CUSTOM:kernel-ipsec`.

How it's set up on the frontend:
- **Packages:** `libcharon-extra-plugins` (it contains `kernel-libipsec`). TUN is built into the kernel.
- **`zz-sentinel.conf`:** `port_nat_t = 443`, `install_routes = yes`, `plugins { kernel-libipsec { load = yes }  dhcp { load = no } }`. The `dhcp` plugin from the same package would
  otherwise bind UDP 68, the server's own DHCP client port.
  charon then encrypts by itself and hands the clear traffic to the TUN card `ipsec0`. While t1 is up, it routes
  172.31.1.2 into `ipsec0`. ESP always travels inside UDP 443.
- **`sentinel-xfrm.service`:** puts `172.31.1.1/32` on a dummy card `ipsec-t1` (`dummy` listed in
  `/etc/modules-load.d/sentinel-t1.conf`), plus two leak guards. Nothing to or from the middleware's tunnel address
  can bypass `ipsec0`, so nothing goes out in clear text while t1 is down:
  - `iptables -I OUTPUT -d 172.31.1.2 ! -o ipsec0 -j DROP`
  - `iptables -I INPUT -s 172.31.1.2 ! -i ipsec0 -j DROP`
- **`t1.conf`** on the frontend has no `if_id`.
- **The IDS** later watches `ipsec0`.

Other servers (2026-12-18): the middleware (`5.15.0-191`), proxy (`6.8.0-147`) and PC (`5.15.0-204`) all run kernels
whose changelog lists both CVEs, so kernel IPsec is safe there. All four servers have a newer kernel waiting for a
reboot (frontend `1116-kvm`). At a planned reboot the frontend could move to kernel IPsec, but only if `1116-kvm`
is confirmed fixed.

The middleware side is unchanged: an xfrm card with `if_id 1`. For the frontend's IDS later: decrypted t1
traffic shows up on `ens3`, not on the dummy card. Switching to `linux-image-generic` would give real cards,
but needs a reboot.

Frontend facts (Step 0, 2026-12-18):
- Ubuntu 22.04, public IP on `ens3` (no NAT);
- nothing on UDP 443 or 172.31.x;
- `app_proxy.inc` holds no IP; it uses the `app_middleware` upstream in `app-pos.conf`.

**Steps 1–3 are automated:** run `bash deploy/uat/setup_t1.sh` from the laptop.
- It asks for the T1 key (hidden). Press Enter instead to generate a new key; it's shown once, to save as T1.
- It checks the frontend first, then sets up both servers and pings through the tunnel.
- It changes no firewall and no nginx. It doesn't restart strongSwan on the middleware, and it reports t2
  before and after.
- It is safe to run again.

Steps (each checked before the next):
1. **Frontend:**
   - install strongSwan;
   - add `zz-sentinel.conf` (`port_nat_t = 443`, `install_routes = no`);
   - add `sentinel-xfrm.service` with `ipsec-t1` (dev `ens3`, `172.31.1.1 peer 172.31.1.2/32`, if_id 1).
2. **Frontend:** write `t1.conf`, the responder (key read with `read -rsp`), then `swanctl --load-all`.
3. **Middleware:**
   - add the `ipsec-t1` card by hand, so the running t2 card isn't recreated;
   - append the 4 t1 lines to `sentinel-xfrm.service` and run `daemon-reload`, without restarting it;
   - write `t1.conf` (the dialler), `swanctl --initiate --child t1-child`, then `ping 172.31.1.1`.
4. **Middleware:**
   - iptables: `-A INPUT -i ipsec-t1 -d 172.31.1.2 -p tcp --dport 443 -j ACCEPT`, then `netfilter-persistent save`;
   - nginx: install the transition version of the middleware app.conf (since replaced by `deploy/uat/nginx/middleware-app-final.conf`; backup `/root/app.conf.before-t1`).
   - Test from the frontend: `curl -s http://172.31.1.2:443/api/method/ping` → pong.
5. **Frontend (the live switch):**
   ```bash
   cp /etc/nginx/conf.d/app-pos.conf /root/app-pos.conf.before-t1
   sed -i 's/203\.0\.113\.20:80/172.31.1.2:443/' /etc/nginx/conf.d/app-pos.conf
   nginx -t && systemctl reload nginx
   ```
   The result is `deploy/uat/nginx/frontend-app-pos.conf`. Test with `curl http://203.0.113.10/api/method/ping`
   and a POS login.
6. **Middleware (close port 80):**
   - install `middleware-app-final.conf`;
   - delete every `--dport 80` iptables rule, then `netfilter-persistent save`.
   - From outside, `curl -m 5 http://203.0.113.20/` times out, and the site still works through the frontend.

Rollbacks:
- frontend: `cp /root/app-pos.conf.before-t1 /etc/nginx/conf.d/app-pos.conf && systemctl reload nginx`;
- middleware: `cp /root/app.conf.before-t1 /etc/nginx/conf.d/app.conf && systemctl reload nginx && iptables -I INPUT -p tcp --dport 80 -j ACCEPT`.

Status: **all steps done.**
- steps 1–3 on 2026-12-18 (t1 ESTABLISHED);
- step 4 (middleware endpoints) and step 5 (frontend → `172.31.1.2:443`) on 2026-12-18;
- step 6 on 2026-12-19: middleware port 80 closed in nginx and iptables. nginx now listens only on `172.31.1.2:443`
  and `:9000`; from outside, `curl http://203.0.113.20/` times out, and the site answers 200 (dev1) through the frontend.

## 12. Frontend monitoring: Suricata + IDS agent → controller → Telegram

- **Suricata** on `ens3` (public card), `HOME_NET` `203.0.113.10`, ET open rules (53,664 signatures), with the
  Ubuntu 22.04 `default-rule-path` fix. It needs about 2 minutes after a restart to load its rules before it logs
  anything.
- **IDS agent** (`sentinel-ids`), built by `make_uat.py` into `build/uat/frontend/`:
  - it watches `ipsec0`, the user-space IPsec card, for scans coming through t1;
  - it forwards Suricata alerts;
  - node name `frontend`, shown in Telegram as "Frontend (public website)";
  - no kill-switch agent, because t1 is never cut.
- **Alert path:** the frontend only knows the middleware's tunnel address, so it posts to `172.31.1.2:9000`.
  `deploy/uat/nginx/middleware-sentinel-alerts.conf` on the middleware forwards **only** `POST /api/alerts` through
  t2 to the controller (`172.31.2.2:9000`). Everything else returns 403, so the frontend can't read the state or
  drive the kill switch.
- **Firewall:**
  - the middleware gets `-A INPUT -i ipsec-t1 -d 172.31.1.2 -p tcp --dport 9000 -j ACCEPT`;
  - the proxy already accepts 9000 on `ipsec-t+`.
- **Signatures:** alerts are HMAC-signed (`X-Sentinel-*` headers, at most 30 s clock skew), so the frontend's
  clock must be NTP-synced.

**Done 2026-12-18:**
- the alert forwarder answers `403` for the state and `401` for an unsigned alert (refused by the controller);
- `sentinel-ids` runs on the frontend (`sniffer on ['ipsec0']`, node `frontend`);
- a scan from the middleware through t1 produced a Telegram alert.

## 13. Automatic bans on all servers, and fewer false alarms (2026-12-19)

**Auto-ban (controller-driven).** A high-severity Suricata alert on an open service, over a real TCP connection
(`app_proto`/HTTP/TLS present, so the source can't be spoofed), makes the controller add the source IP to its ban
list (`policy.auto_ban`, 7 days).
- Every server's IDS agent asks `POST /api/bans` every 2 s and applies new IPs with
  `fail2ban-client set recidive banip <ip>` (all ports). The frontend asks through the middleware's forwarder,
  which allows only `/api/alerts` and `/api/bans`.
- The Telegram alert says "being banned on all servers". After the servers confirm (8 s at most), a second message
  says "⛔ Attacker banned … Applied on: Frontend, Middleware, Proxy, PC".
- **Only inbound attacks are banned:** a TCP connection made *to* one of the server's open ports
  (`suricata_open_ports`). Replies from sites we call (Frappe Cloud, Telegram) and UDP/single-packet alerts are never
  banned, nor are private and tunnel addresses.
- **No server holds another server's public IP for this:** the servers only reach each other through the tunnels
  (172.31.x.x), so they never need a never-ban entry. `policy.never_ban` is for admin/office IPs only.
- Unban everywhere: `fail2ban-client set recidive unbanip <ip>` on each server. The controller's list expires
  after 7 days.

**Closed-port filter.** Suricata sees packets before the firewall drops them, so probes to closed ports (for
example the Realtek exploit on UDP 9034) used to become "high" alerts. `ids.suricata_open_ports` (frontend 22/80/443,
others 22/443) now drops alerts for any other port.

## 14. Frontend nginx upgraded to 1.30.9 (2026-12-19)

The frontend now runs the same nginx as the other three servers: nginx.org 1.30.9, which supports HTTP/2 and
HTTP/3. Before, it ran Ubuntu's 1.18.0.
- **Repo:** `/etc/apt/sources.list.d/nginx.list` (signed-by `/usr/share/keyrings/nginx.gpg`) with a pin in
  `/etc/apt/preferences.d/99nginx`.
- **Config:** the old one was kept as it is (`--force-confold`). The 6 unused Ubuntu modules were removed; their
  `modules-enabled` links are in `/root/nginx-1.18-modules-enabled/`. The package's `conf.d/default.conf` was deleted.
- **Backups:** `/root/nginx-1.18-etc-backup.tgz` (all of /etc/nginx) and `/root/nginx-1.18-packages.txt`.
  Rollback: delete the repo and pin files, run `apt-get install --allow-downgrades $(cat /root/nginx-1.18-packages.txt)`,
  restore the tarball, restart nginx.
- **Downtime:** about 9 s. Checked afterwards: API pong, home 302, login page 200 from the internet, fail2ban,
  Suricata and the IDS agent all active.
- **Still HTTP/1.1:** browsers use HTTP/2 only over TLS. HTTP/2 (and HTTP/3) gets switched on together with HTTPS
  on 443 once the domain exists.

## Open items
- Middleware memory: Suricata takes about 620 MB of its 1.9 GB (881 MB still available). Watch it with
  `check_all.sh`; if it gets tight, use a smaller rule set on this server.
- Boot order (tunnel cards → strongSwan → nginx): verify at the next planned reboot. Everything is enabled, and
  `ip_nonlocal_bind` covers nginx starting early.
- The lab Telegram relay on the laptop is stopped **and disabled** (2026-12-18). For a lab demo, either give UAT
  its own bot first, or stop UAT's relay before running `systemctl --user enable --now sentinel-telegram`.
- `/root/.bash_history` on the servers contains IPs from manual commands. Clear it if needed.
- t1 (frontend ⇄ middleware) and closing the middleware's port 80: see section 11.
- Frontend Suricata and IDS agent (watch `ipsec0` and `ens3`). Frontend firewall: done (§7).
- dev1/dev2: decided: middleware → dev1 direct (default), PC → dev2 via the chain (`Host: chain.middleware.internal`). Files in `deploy/uat/nginx/`, not applied yet. How the POS calls dev2 is still open (developer).
- TLS certificates inside the tunnels (skipped for now).
- PC firewall review (ufw and hosting-panel owners) and the provider sysctl warnings.
- SSH limited to admin IPs, then turn the SSH brute-force alerts back on.
- A separate Telegram bot for UAT.

## 15. Inside-the-server detection (host watch) and automatic cut for case 3 (built 2026-12-21, NOT installed yet)

### What is new
- **`src/sentinel/hostwatch.py`** runs inside the IDS agent on all 4 servers. It only reads; it changes nothing.
  - **Logins:** an alert for every successful SSH login with a password or with a key that is not the admin key
    (`~/.ssh/uat_ed25519`; only its fingerprint goes into the config). New users and password changes are reported too.
  - **Files:** accounts, SSH keys, sudoers, cron, systemd units, ld.so.preload, PAM and the Sentinel code/config
    raise an alert. nginx, fail2ban, iptables and Suricata configs send a Telegram notice only, so your own edits
    don't open incidents. A program dropped in /tmp, /var/tmp or /dev/shm raises an alert.
  - **Processes:**
    - crypto miners: name, command line, or a program using 90% CPU for 5 minutes;
    - reverse shells: a shell wired to a TCP connection;
    - programs running from /tmp or from memory;
    - programs started by nginx;
    - hacker commands (`curl|sh`, `/dev/tcp`, `nc -e` …);
    - scanning and tunnelling tools.
  - **Network:**
    - Learning: for the first 15 minutes after the first start, it records normal use in
      /var/lib/sentinel/hostwatch-baseline.json.
    - After that, each new program+destination is reported once.
    - Also reported: mining or backdoor ports, a new listening port, and more than 200 MB uploaded to one address
      in 10 minutes.
  - **Heartbeat:** every 30 s. The controller tells Telegram when an agent is silent for 2 minutes, or Suricata or
    fail2ban stopped. This is muted while the backend is cut off.
- **Scan detector:**
  - It now sees THIS server scanning others: 20 targets in 10 s → `outbound-scan`.
  - On the proxy and the PC it also watches the public card (found from the default route): one source hitting
    12 ports in 60 s → `core-scan`.
  - The middleware now watches `ipsec-t1` too, so a scan from the frontend is seen there.
- **Cut policy (`always_cut`, applies even in manual mode):**

| Case | Example | Action |
|---|---|---|
| 1 outside | internet attacks the frontend | ban + alert with Detach button |
| 2 inside frontend | miner, malware, reverse shell, frontend scanning the middleware | alert with Detach button; `/detach` in the group |
| 3 moving deeper | proxy sees a scan from a tunnel (middleware→proxy), PC sees one from the proxy, or the middleware / proxy / PC itself scans | **automatic cut** (t2 + t3 configs deleted, as with Detach) |

  Inside alerts always arrive as their own Telegram message with the Detach button. They are never folded into an
  older open incident.
- **Middleware nginx** `sentinel-alerts.conf`: adds `POST /api/heartbeat` and `POST /api/health` (the frontend's
  heartbeat and notices).

### Install (one server at a time: frontend, middleware, pc, proxy last)
On the laptop: `python3 deploy/uat/make_uat.py`. Then for each server, NODE = frontend | middleware | pc | proxy:
```bash
scp -r build/uat/NODE/opt/sentinel/sentinel NODE:/root/sentinel-new
scp build/uat/NODE/sentinel.json NODE:/root/sentinel-new.json
ssh NODE 'set -e
  tar czf /root/sentinel-before-hostwatch.tgz /opt/sentinel /etc/sentinel/sentinel.json
  rm -rf /opt/sentinel/sentinel.old && mv /opt/sentinel/sentinel /opt/sentinel/sentinel.old
  mv /root/sentinel-new /opt/sentinel/sentinel
  install -m 600 /root/sentinel-new.json /etc/sentinel/sentinel.json && rm /root/sentinel-new.json
  systemctl restart sentinel-ids && sleep 3 && systemctl is-active sentinel-ids
  journalctl -u sentinel-ids -n 20 --no-pager | grep -E "host watch|learning|baseline|exec events|public card|ERROR"'
```
Also do these on two servers:
- **middleware:** copy `deploy/uat/nginx/middleware-sentinel-alerts.conf` to /etc/nginx/conf.d/sentinel-alerts.conf,
  then run `nginx -t && systemctl reload nginx`.
- **proxy:** the controller and the Telegram relay run as user `sentinel`, so the config must be readable by that
  group. Run `chgrp sentinel /etc/sentinel/sentinel.json && chmod 640 /etc/sentinel/sentinel.json`, then
  `systemctl restart sentinel-controller sentinel-telegram`. With `600` both crash with "Permission denied"
  (this happened on 2026-12-21). The admin token is in `/etc/sentinel/admin.env`.

Rollback on any server:
```bash
tar xzf /root/sentinel-before-hostwatch.tgz -C / && rm -rf /opt/sentinel/sentinel.old && systemctl restart sentinel-ids
```

### Status
Installed on all 4 servers on 2026-12-21, about 10:51 UTC, in the order proxy, middleware, PC, frontend:
- dry run clean on every server;
- the proxy needed `640 root:sentinel` on its config (see above);
- heartbeats from all 4 confirmed.
- The frontend has no /var/log/auth.log, so its login watch reads the systemd journal.

### Which address triggers what
| Target / source | Whose | Seen by | Result |
|---|---|---|---|
| `172.31.1.2` | middleware, t1 | frontend (`outbound-scan`) + middleware (`port-scan` from 172.31.1.1) | case 2: alert + Detach button |
| `172.31.2.2` | proxy, t2 | proxy (`port-scan` from 172.31.2.1) | case 3: automatic cut |
| `172.31.3.2` | PC, t3 | PC (`port-scan` from 172.31.3.1) | case 3: automatic cut |
| any, from middleware/proxy/PC | – | that server (`outbound-scan`) | case 3: automatic cut |

The cut always deletes t2 and t3 only. **t1 stays up**, so Frappe Cloud keeps serving the POS through
middleware → t1 → frontend.

### Test after install (harmless)
- **Frontend, case 2:** `cp /bin/sleep /tmp/xmrig && /tmp/xmrig 20; rm /tmp/xmrig` → Telegram "INSIDE the
  Frontend … crypto-miner" with the Detach button. Press Keep connected.
- **Heartbeat:** `systemctl stop suricata` on one server for 3 minutes → "Blind spot"; start it → "working again".
- **Frontend, case 2:** the frontend scans the middleware. Run
  `for p in $(seq 1 30); do (timeout 2 bash -c "</dev/tcp/172.31.1.2/$p" 2>/dev/null &); done; sleep 3`.
  Expect two alerts with buttons and no cut.
- **Frontend, reverse shell:**
  `python3 -c "import socket,subprocess;s=socket.create_connection(('127.0.0.1',22));subprocess.run(['sh','-c','sleep 15'],stdin=s,stdout=s)"`
- **Middleware, case 3:** the same loop against `172.31.2.2` gives an automatic cut of t2 and t3. dev2 stays down
  until `./sentinel restore`; dev1 and the POS keep working.
- **Don't scan the proxy or PC public IP from the admin laptop.** fail2ban on the PC may ban the admin address.
  Use another machine.
- Each finding is reported once per program/file. To repeat a test, use a new name (e.g. `/tmp/xmrig2`).

## 16. Keep-and-resend for alerts, frontend state folder, tempban (2026-12-21)
### Keep and resend (`src/sentinel/alerts.py`)
- **Problem:** during a cut (t2/t3 deleted), the frontend, middleware and PC cannot reach the controller, and their
  alerts were lost. 619 failed deliveries on the middleware during the case 3 test.
- **Now:** an alert or notice that can't be delivered within about 10 s is saved on that server in
  `/var/lib/sentinel/alert-spool.jsonl` (mode 600, at most 5000 entries, oldest dropped first).
  - After one failure, new alerts go straight to the file for 20 s instead of waiting 10 s each.
  - Every 10 s the agent tries to send the file, oldest first. Each message carries `late_s` (how late it is),
    and the file is deleted once everything is sent.
- **A late alert (more than 60 s) never triggers an automatic cut** (`controller.auto_cut`). Otherwise the first
  thing after a restore would be a new cut for something that happened during the old one. Telegram adds
  "⏳ Delivered late: this happened at …", with the Detach button.
- Activity breadcrumbs and heartbeats are not kept.
- Tested on the laptop: 4 messages kept while down, delivered in order once up, file cleared, live alert still cuts,
  the same alert 15 min late does not.

### Frontend state folder (`src/sentinel/hostwatch.py`)
- The frontend has no `/var/lib/sentinel`: it runs no kill-switch agent, which is what normally creates it.
- So host watch kept its baselines only in memory. After a restart it would learn again for 15 minutes and miss
  file changes made while it was stopped.
- Host watch now creates the folder itself.

### tempban rule on the frontend
- `-A INPUT -m set --match-set tempban src -j DROP` was added by hand by the admin, and stays.
- It is deliberately **not** saved in /etc/iptables/rules.v4: the ipset `tempban` is not recreated at boot, so
  `iptables-restore` would fail on that line and load no firewall at all.
- `./sentinel status` leaves this rule out of its "firewall saved?" comparison.

### Admin addresses
- The admin laptop has three public addresses (multi-WAN): 192.0.2.11, 192.0.2.12 and 192.0.2.13.
- They are in `never_ban` and in host watch `admin_ips` (`ADMIN_IPS` in make_uat.py).
- On 2026-12-21 two of them had been auto-banned on all 4 servers:
  - 192.0.2.13 after a manual `/@fs` test;
  - 192.0.2.11 after rapid SSH retries flagged as an SSH scan.
- Symptom: random "Connection refused", depending on which line the laptop used.
- `restore_all.sh` accepts `SSH_PASSWORDS=1` for when the key is not available. Its last step now really checks
  dev2 through the chain; the old check only reached dev1.
