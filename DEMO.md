# Sentinel UAT: demo script

A walk-through to show that the setup works. Each step says **where** to run it, **what** to type, and **what
the audience should see**. It takes about 30 minutes. Steps 1–7 change nothing. Step 8 (Detach) really cuts
dev2, and step 9 restores it.

## Before the demo (10 minutes)
- **Prerequisite:** Stage C is done, so the frontend's nginx points at `172.31.1.2:443` (the t1 tunnel).
  Check on the frontend: `grep "upstream app_middleware" /etc/nginx/conf.d/app-pos.conf` → `server 172.31.1.2:443`.
- **Open 6 windows:** a laptop terminal; SSH as root to the frontend, middleware, proxy and PC (label each
  window); the Telegram group; a browser.
- **Have the T2 and T3 keys** ready in the password manager for step 9. Never show them on screen.
- On the frontend, check that `tcpdump` is installed (`command -v tcpdump`); if not, run `apt install -y tcpdump`.
- On the laptop, run `cd ~/sentinel && bash deploy/uat/check_all.sh`. Everything should be active, and the
  tunnels should be up.

## The picture to show first
```
browser ──HTTP──► FRONTEND (POS pages)
                     ║ t1  IPsec, UDP 443 (encrypted)
                     ▼
                 MIDDLEWARE ──┬── default ─────────────────────────────► app-dev1  (direct)
                              └── Host: chain.middleware.internal
                                     ║ t2  IPsec, UDP 443
                                     ▼
                                   PROXY  (controller + Telegram)
                                     ║ t3  IPsec, UDP 443
                                     ▼
                                    PC ────────────────────────────────► app-dev2  (only via this chain)
```
Points to make:
- every hop is encrypted on port 443;
- every server runs an IDS;
- one Telegram button cuts the chain to dev2;
- the frontend and middleware never learn the proxy or PC addresses.

---

## 1. The website works
**Browser:** open `http://203.0.113.10/`, log in to the POS, and open billing and a few pages.

**Laptop:** show which Frappe site answered.
```bash
curl -s -D - -o /dev/null http://203.0.113.10/api/method/ping | grep -i "^HTTP\|allow-origin"
```
**Shows:** `200 OK` and `Access-Control-Allow-Origin: https://app-dev1.example.com`.

## 2. All three tunnels are up
**Middleware:**
```bash
swanctl --list-sas 2>/dev/null | grep -E "^t[0-9]|AES"
```
**Shows:** `t1 ESTABLISHED` (to the frontend), `t2 ESTABLISHED` (to the proxy), and both using `AES_GCM_16_256`.

**PC:**
```bash
swanctl --list-sas 2>/dev/null | grep -E "^t[0-9]"
```
**Shows:** `t3 ESTABLISHED`.

## 3. The traffic is really encrypted
**Frontend.** This is what goes over the internet to the middleware, so only encrypted UDP 443 should appear:
```bash
timeout 15 tcpdump -ni ens3 -c 6 udp port 443 and not port 53
```
Reload a POS page in the browser while it runs.
**Shows:** only `UDP ... 443 > ... 443` packets. No HTTP and no readable text.

**Frontend.** The same traffic after decryption, inside the tunnel card:
```bash
timeout 15 tcpdump -ni ipsec0 -c 6 -A tcp port 443 | grep -E "GET|POST|Host:" | head
```
Reload a page.
**Shows:** readable `GET /api/...` lines. They exist **only inside** the tunnel.

**Middleware.** The tunnel counters go up with each page load:
```bash
swanctl --list-sas --ike t1 | grep -E "bytes_i|bytes_o"
```
Run it, reload a page, and run it again. **Shows:** larger numbers the second time.

## 4. Two backends through one middleware
**Frontend:**
```bash
curl -s -D - -o /dev/null http://172.31.1.2:443/api/method/ping | grep -i "allow-origin"
curl -s -D - -o /dev/null -H "Host: chain.middleware.internal" http://172.31.1.2:443/api/method/ping | grep -i "allow-origin"
```
**Shows:**
- first line: **app-dev1** (the middleware connects directly);
- second line: **app-dev2** (middleware → proxy → PC → dev2).

dev2 can only be reached this way.

## 5. Each server knows only its neighbour
**Frontend.** Its nginx holds no public IP of the middleware, only the tunnel address:
```bash
grep "upstream app_middleware" /etc/nginx/conf.d/app-pos.conf
grep -rl "203\.0\.113\.20" /etc/nginx/ || echo "no middleware IP in nginx"
```

**Middleware.** It holds no address of the proxy or PC anywhere:
```bash
grep -rlE "198\.51\.100\.30|198\.51\.100\.40" /etc/ 2>/dev/null || echo "middleware: no proxy/PC IP anywhere in /etc"
```

**Frontend.** Its tunnel config doesn't contain the middleware's IP either; it only waits to be dialled:
```bash
grep -E "remote_addrs" /etc/swanctl/conf.d/t1.conf
```
**Shows:** `remote_addrs = %any`.

## 6. Firewalls and fail2ban
**Frontend:**
```bash
iptables -S INPUT | head -12 ; fail2ban-client status | tail -1
```
**Shows:**
- policy `DROP`;
- only 22, 80/443 (website) and UDP 443 (tunnel) allowed;
- the t1 leak guard as the first rule;
- jails: `nginx-badbots-sentinel, nginx-botsearch, recidive, sshd`.

**Laptop.** The middleware's port 80 is closed, once Stage D is done:
```bash
curl -s -m 5 http://203.0.113.20/ ; echo "exit=$?"
```
**Shows:** `exit=28` (timeout). If Stage D isn't done yet, skip this step and explain that port 80 is about to be
closed.

**Laptop.** The tunnel addresses can't be reached from the internet:
```bash
curl -s -m 5 http://172.31.2.2:443/ ; echo "exit=$?"
```
**Shows:** a failure. The addresses only exist inside the tunnels.

## 7. Intrusion detection → Telegram alert (no cut)
**Middleware.** Simulate an attacker who got onto the middleware and scans the proxy through the tunnel:
```bash
for p in $(seq 20 45); do timeout 0.3 bash -c "echo > /dev/tcp/172.31.2.2/$p" 2>/dev/null; done; echo scan done
```
**Telegram shows**, within a few seconds, an alert like **port-scan / high** from the middleware, with the
buttons **🔴 Detach backend / 📜 Show trail / ✅ Keep connected**.

Press **📜 Show trail** to show the evidence, then **✅ Keep connected**. Point out that nothing was cut
automatically: a human decides (manual mode).

## 8. The kill switch: cut dev2 from Telegram
**Telegram:** send `/detach demo` (or press 🔴 Detach backend on an alert).
**Telegram shows:** the cut confirmed, with times in milliseconds.

**Frontend:**
```bash
curl -s -o /dev/null -w "dev1 (default): %{http_code}\n" http://172.31.1.2:443/api/method/ping
curl -s -o /dev/null -w "dev2 (chain):   %{http_code}\n" -H "Host: chain.middleware.internal" http://172.31.1.2:443/api/method/ping
```
**Shows:**
- dev1 (default): `200`. The POS keeps working;
- dev2 (chain): `502`. The protected backend is cut off.

**Middleware and PC.** The tunnel configs are **gone**, not just disconnected:
```bash
ls /etc/swanctl/conf.d/ ; swanctl --list-sas 2>/dev/null | grep -E "^t[0-9]"
```
**Shows:**
- middleware: only `t1.conf` is left (t2 deleted) and only t1 is up;
- PC: no `t3.conf` and no tunnel.

**Browser:** the POS still works, because it uses dev1.

Point out: **Telegram can cut, but it can never reconnect.**

## 9. Restore (only an admin with the keys can do it)
**Laptop:**
```bash
bash deploy/uat/restore_all.sh          # asks for the T2 and T3 keys (hidden), then the root passwords
```

**Frontend:**
```bash
curl -s -o /dev/null -w "dev2 (chain): %{http_code}\n" -H "Host: chain.middleware.internal" http://172.31.1.2:443/api/method/ping
```
**Shows:** `200` again.

## 10. Wrap-up
**Laptop:**
```bash
bash deploy/uat/check_all.sh
```
**Shows:** all services active, all tunnels up, and no foreign IPs.

| Shown | Step |
|---|---|
| Website works, served by dev1 | 1 |
| 3 encrypted tunnels, all on port 443 | 2, 3 |
| dev2 only reachable through the protected chain | 4 |
| No server knows more than its neighbour | 5 |
| Firewalls, fail2ban, closed public ports | 6 |
| Attack detected → Telegram alert, human decides | 7 |
| One command cuts dev2 in milliseconds; the POS stays up | 8 |
| Reconnecting needs the keys, not Telegram | 9 |

## If something goes wrong
- **Step 3: no packets.** Reload the page during the 15 seconds, or raise `timeout` to 30.
- **Step 7: no alert.** On the proxy, run `journalctl -u sentinel-ids -n 20`. Run the scan loop again with more
  ports (`seq 20 80`).
- **Step 9: t2 or t3 not up.** Run `restore_all.sh` again. It's safe to repeat.
- **The POS breaks at any point.** On the frontend, run
  `cp /root/app-pos.conf.before-t1 /etc/nginx/conf.d/app-pos.conf && systemctl reload nginx`. This goes back to
  the old path over port 80, but only while Stage D isn't done.
