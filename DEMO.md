# Sentinel UAT: demo script

A walk-through to show that the setup works. Each step says **where** to run it, **what** to type, and **what
the audience should see**. It takes about 30 minutes. Steps 1–7 change nothing. Step 8 (Detach) really cuts
dev2, and step 9 restores it. Step 11 (the new database lockdown) runs **on the laptop only**, on the KVM VM `test-pc`
that plays the PC: it is not on the real servers yet.

## Before the demo (10 minutes)
- **Prerequisite:** Stage C is done, so the frontend's nginx points at `172.31.1.2:443` (the t1 tunnel).
  Check on the frontend: `grep "upstream app_middleware" /etc/nginx/conf.d/app-pos.conf` → `server 172.31.1.2:443`.
- **Open 6 windows:** a laptop terminal; SSH as root to the frontend, middleware, proxy and PC (label each
  window); the Telegram group; a browser.
- **Have the T2 and T3 keys** ready in the password manager for step 9. Never show them on screen.
- On the frontend, check that `tcpdump` is installed (`command -v tcpdump`); if not, run `apt install -y tcpdump`.
- On the laptop, run `cd ~/sentinel && bash deploy/uat/check_all.sh`. Everything should be active, and the
  tunnels should be up.
- **For step 11 (optional):** on the laptop:
  - start the VM if it is off: `virsh -c qemu:///system start test-pc`;
  - start the controller and check everything: `cd ~/sentinel/deploy/test-pc && ./testpc.sh setup` (only the
    first time, or after changing code) or just `./testpc.sh status`;
  - expect `backend connected | db locked: False`, `t3 config: present`, `locked: false` and the backend API
    answering with items;
  - have **your admin key** ready in the password manager (made in `MANUAL-TEST.md` step 1.2). Never show it.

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

## 7. Someone is inside the frontend → Telegram alert, a human decides (case 2)
Which tunnel address a test touches decides what happens:

| Address | Whose | Seen by | Result |
|---|---|---|---|
| `172.31.1.2` | middleware (t1) | frontend + middleware | case 2: alert with buttons, **no cut** |
| `172.31.2.2` | proxy (t2) | proxy | case 3: **automatic cut** |
| `172.31.3.2` | PC (t3) | PC | case 3: **automatic cut** |

**Frontend.** A fake crypto-miner. It is `sleep` under a miner's name, uses no CPU and stops after 20 s:
```bash
cp /bin/sleep /tmp/xmrig && /tmp/xmrig 20; rm -f /tmp/xmrig
```
**Telegram shows:** 🚨🚨 **INSIDE the Frontend: a crypto-miner is running**, often followed by **a program
appeared in a temp folder**, each with **🔴 Detach backend / ✅ Keep connected**. (There is no Show trail
button any more; `/trail <ip>` in the group still shows what an attacker IP did.)

**Frontend.** The frontend scans the next server, the middleware (its t1 address):
```bash
for p in $(seq 1 30); do (timeout 2 bash -c "</dev/tcp/172.31.1.2/$p" 2>/dev/null &); done; sleep 3
```
**Telegram shows:**
- **INSIDE the Frontend: the server itself is scanning other machines**;
- the Middleware reports a port scan from `172.31.1.1`.

Both come with the buttons. **Nothing is cut**: the frontend is the edge, so a human decides.

Press **✅ Keep connected**. Point out that `/detach` in the group would cut at any time.

Optional: a fake reverse shell. It connects to its own SSH port and sleeps 15 s:
```bash
python3 -c "import socket,subprocess;s=socket.create_connection(('127.0.0.1',22));subprocess.run(['sh','-c','sleep 15'],stdin=s,stdout=s)"
```
**Telegram shows:** **INSIDE the Frontend: a shell is connected to the network**.

## 8. The attack moves deeper → automatic cut (case 3)
**Middleware.** Simulate an attacker on the middleware scanning the proxy through t2:
```bash
for p in $(seq 1 30); do (timeout 2 bash -c "</dev/tcp/172.31.2.2/$p" 2>/dev/null &); done; sleep 3
```
**Telegram shows**, within seconds, without anyone pressing a button:
- the alert with **⏱ Cutting off the main backend now…**;
- **🔒 The main backend is now cut off**, with times in milliseconds.

The same happens when the proxy scans the PC (`172.31.3.2`), or when the middleware, proxy or PC itself scans
anything. (Without an attack, `/detach demo` in the group cuts the same way.)

**Frontend:**
```bash
curl -s -o /dev/null -w "dev1 (default): %{http_code}\n" http://172.31.1.2:443/api/method/ping
curl -s -o /dev/null -w "dev2 (chain):   %{http_code}\n" -H "Host: chain.middleware.internal" http://172.31.1.2:443/api/method/ping
```
**Shows:**
- dev1 (default): `200`. t1 stays up, so Frappe Cloud keeps serving the POS through the middleware;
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
| Intruder inside the frontend → Telegram alert, human decides | 7 |
| Attack moving deeper → dev2 cut automatically in milliseconds; the POS stays up | 8 |
| Reconnecting needs the keys, not Telegram | 9 |
| New: Detach also stops + locks MariaDB and reboots the PC; only the admin key unlocks (VM test) | 11 |

## 11. New Detach flow: the database is stopped and locked (VM test)
**Not on the real servers yet.** The KVM VM `test-pc` on the laptop plays the PC: MariaDB, a test backend API
and the new Sentinel agent. The **real controller** runs on the laptop (Docker); `./testpc.sh detach` makes the
same call as the Telegram Detach button. Only the last hop to Telegram is replaced: the messages go to a log
(`./testpc.sh telegram`). The VM **really reboots**.

What the new Detach does on the PC, in this order:
1. deletes its tunnel config (t3), as today (on the VM a dummy `t3.conf`; on the real PC the real t3);
2. stops the **backend first, then MariaDB** (clean shutdown: open writes finish or roll back, files closed);
3. **locks** both: systemd refuses to start them (boot, `systemctl start`, auto-restart);
4. waits until both have **really stopped**, then **reboots**. If one won't stop, it does **not** reboot (still
   cut off and locked) and says so;
5. after the reboot: still locked, no second reboot. Only the **admin key** unlocks.

All on the **laptop**, in `~/sentinel/deploy/test-pc`. (Want to type every command yourself? Follow
`deploy/test-pc/MANUAL-TEST.md` Part 2: same steps, by hand.)

**a) Normal state.**
```bash
./testpc.sh status
```
**Shows:** `backend connected | db locked: False`, `t3 config: present`, MariaDB and backend `active/enabled`,
the backend API answering with items from the database.

**b) Optional: keep writing to the database during the cut** (proves no data is lost):
```bash
./testpc.sh ssh 'sudo mariadb ppdb -e "DROP TABLE IF EXISTS writes; CREATE TABLE writes (id INT PRIMARY KEY AUTO_INCREMENT, ts DATETIME(3))"; sudo rm -f /root/ok.txt; sudo nohup bash -c "while true; do mariadb ppdb -e \"INSERT INTO writes (ts) VALUES (NOW(3))\" 2>/dev/null && echo ok >> /root/ok.txt; done" >/dev/null 2>&1 &'
```

**c) Press Detach and watch the VM reboot.**
```bash
./testpc.sh detach
while true; do ./testpc.sh ssh 'uptime -s' 2>/dev/null || echo "VM down (rebooting)"; sleep 3; done   # Ctrl-C when back
./testpc.sh status; ./testpc.sh telegram
```
**Shows:**
- the VM goes down a few seconds after Detach and is back in about 20 s, with a new `up since` time;
- `backend ISOLATED | db locked: True`, `t3 config: DELETED`, `isolated: true`;
- `locked: true`, MariaDB and backend `inactive/disabled`, the backend API gives **no answer**;
- Telegram: **🔒 The main backend is now cut off**, listing for the PC *"closed the encrypted tunnel; stopping
  the backend + MariaDB, locking them (admin key needed), then rebooting"*, then **🔒 Database LOCKED on the PC …
  The server is rebooting.** (On the real servers this second message arrives after the restore: the PC's t3 is
  already gone, so it is kept on the PC and delivered late.)

**d) Try to start the database without the key** (as root on the VM):
```bash
./testpc.sh ssh 'sudo systemctl start mariadb; systemctl is-active mariadb; sudo journalctl -u mariadb -n 1 --no-pager'
```
**Shows:** `inactive` and *"skipped, unmet condition check ConditionPathExists=!/var/lib/sentinel/db-locked"*:
systemd refuses. If someone deletes the lock rule and starts it anyway, Sentinel stops it again within 5 s and
Telegram shows **🚫 Someone tried to start the locked database**.

**e) Bring the tunnel back. The database stays locked.**
```bash
./testpc.sh restore; sleep 5; ./testpc.sh status
```
**Shows:** `backend connected | db locked: True`, `isolated: false` but still `locked: true` and no backend
answer. Telegram: **🔓 The main backend is connected again … 🔒 The PC's database is still LOCKED. Unlock it with
the admin key: `./sentinel unlock-db`**. Point out: **restoring the network does not open the database**: that is
a separate step.

**f) Wrong key, then the admin key.**
```bash
./testpc.sh unlock        # type anything wrong
./testpc.sh unlock        # type YOUR admin key (hidden)
```
**Shows:**
- wrong key: `NOT unlocked: wrong admin key` (it takes a few seconds: guessing is slowed down), Telegram
  **⛔ Unlock refused**;
- admin key: `UNLOCKED: mariadb: running; pp-backend: running`, Telegram **🔓 Database unlocked**;
- `./testpc.sh status`: `db locked: False` and the backend API answers again.

On the real servers (once installed) the same unlock is `./sentinel unlock-db` on the laptop: it asks for the
admin key hidden, sends it over SSH to the PC, and `./sentinel db-status` shows the lock.

**g) If you did b): no data was lost.**
```bash
./testpc.sh ssh 'echo "client OK: $(sudo sh -c "wc -l < /root/ok.txt")  rows: $(sudo mariadb -N ppdb -e "SELECT COUNT(*) FROM writes")"; sudo mariadb ppdb -e "CHECK TABLE writes" | tail -1'
```
**Shows:** `rows` is **equal to** `client OK` (or 1 more: a write can be saved at the very moment the client is
stopped, before it notes it) and the table check says `OK`. What matters: `rows` is **never lower**, so no write
that was confirmed is ever lost (tested in the Docker run: 465 = 465, no crash recovery needed).

After the demo: the VM is back to normal and can stay. `./testpc.sh stop` stops the laptop controller;
`virsh -c qemu:///system shutdown test-pc` shuts the VM down.

Point out:
- the reboot never happens in the middle of a write: the database is stopped cleanly first, and the PC only
  reboots once it has really stopped;
- the lock held even when the VM was hard powered off (tested);
- not encryption: someone who already has root could remove the lock by hand, but Sentinel puts it back and
  reports it, and the admin key is the only proper way to unlock.

No VM? The Docker copy still works the same way: `cd ~/sentinel/deploy/pc-sim && ./sim.sh up`, then the same
commands with `./sim.sh` (its "reboot" is the container restarting).

## 12. The same flow on the REAL chain, the VM as the PC (tested 2026-12-23)
The real **frontend → middleware → proxy** chain sends dev2 to the VM `test-pc` on the laptop (it takes the real
PC's place on t3, as `backend.t3` with the T3 key). The **real Telegram Detach button** gives the order. Full
guide, every command: `deploy/test-pc/RUN-THE-TEST.md`. The real PC stays cut and untouched (`SKIP_PC=1`).

**Needs:** the laptop on the **phone hotspot**: the office network blocks outgoing UDP 443 (the tunnel port).
In each laptop terminal first:
```bash
cd ~/sentinel
VMIP=$(virsh -c qemu:///system domifaddr test-pc | grep -oE '192\.168\.122\.[0-9]+')
tvm() { ssh -i ~/.ssh/sentinel_ed25519 sentinel-admin@"$VMIP" "$@"; }
```

**a) Connect the VM to the chain** (from a cut state):
```bash
SKIP_PC=1 ./sentinel restore        # T2 + T3 keys; "3/4 PC: SKIPPED"
tvm 'sudo swanctl --load-all; sudo swanctl --initiate --child t3-child; ping -c 2 172.31.3.1'
curl -s -H "Host: chain.middleware.internal" http://203.0.113.10/api/items      # the VM's items through the real chain
```

**b) Press 🔴 Detach backend in Telegram.** What happens:
1. the controller (proxy) orders the cut; the middleware deletes t2;
2. the VM asks the controller every 0.5 s through t3 and gets the order **before** the proxy closes t3 (the
   controller waits up to 3 s for the PC's answer);
3. the VM deletes t3.conf, stops the **API, then MariaDB** (clean shutdown), locks both, waits until they have
   really stopped, then **reboots after 5 s**;
4. the proxy deletes its t2/t3. dev1 (the site) keeps working.

Tested: **locked in 1.4 s**, MariaDB *"Shutdown complete"* before the reboot, back up in ~4 s, **671 writes
confirmed = 671 rows**, table OK, no crash recovery.

**c) After the reboot: check that everything is down** (on the VM: `tvm`, then `sudo -i`):
```bash
uptime                                       # booted a minute ago
systemctl is-active mariadb pp-backend       # inactive inactive
systemctl is-enabled mariadb pp-backend      # disabled disabled
curl -s -m 3 http://127.0.0.1:8000/api/items || echo "API: no answer"
mariadb -e "select 1" || echo "DB: not running"
ls /etc/swanctl/conf.d/                      # empty: t3 deleted
systemctl start mariadb; systemctl is-active mariadb      # inactive: systemd refuses
SENTINEL_CONFIG=/etc/sentinel/sentinel.json PYTHONPATH=/opt/sentinel python3 -m sentinel.lockdown status
```

**d) Bring everything back: tunnels first, then the application.**
Laptop: `SKIP_PC=1 ./sentinel restore` (T2 + T3 keys). VM, as root, **one line at a time** (a pasted block after
`sudo -i` is swallowed):
```bash
read -rsp "T3 key: " K; echo
sed "s/__T3_KEY__/$K/" /root/t3.conf.template > /etc/swanctl/conf.d/t3.conf; unset K; chmod 600 /etc/swanctl/conf.d/t3.conf
swanctl --load-all && swanctl --initiate --child t3-child && ping -c 2 172.31.3.1
```
Telegram: *connected again … database still LOCKED*; dev2 gives **502** (the VM answers, its API is locked). Then
the admin key, on the VM as root:
```bash
SENTINEL_CONFIG=/etc/sentinel/sentinel.json PYTHONPATH=/opt/sentinel python3 -m sentinel.lockdown unlock
```
→ `UNLOCKED: mariadb: running; pp-backend: running`; dev2 returns items again; Telegram *🔓 Database unlocked*.

**e) When finished: give t3 back to the real PC** (works from the office line too):
```bash
tvm 'sudo swanctl --terminate --ike t3 --force; sudo rm -f /etc/swanctl/conf.d/t3.conf; sudo systemctl disable --now sentinel-isolation strongswan'
./sentinel restore                  # normal restore: ends "OK: dev2 answers 200 through t2 + t3"
```

## 13. Questions people ask about the lock and the admin key
**Who keeps the backend and DB down after the reboot?** The PC itself, with three locks that need no network and
survive every reboot:

| Lock | Where | What it does |
|---|---|---|
| flag file | `/var/lib/sentinel/db-locked` | its existence means "locked" |
| systemd rule | `/etc/systemd/system/mariadb.service.d/zz-sentinel-lock.conf` (same for `pp-backend`) | *start only if the flag does not exist*: skipped at boot, manual start refused |
| watchdog | the `sentinel-isolation` agent, every 5 s | anything started anyway is stopped again; Telegram *🚫 Someone tried to start the locked database* |

The services are also **disabled**. The controller only gives the order: it, Telegram, `./sentinel restore` and a
reboot can **not** unlock.

**Where is the admin key checked?** On the PC, by `lockdown.py`. The key itself is stored **nowhere**; the PC keeps
only a one-way hash (PBKDF2-SHA256, 300 000 rounds) in `/etc/sentinel/sentinel.json`
(`isolation_agent.lockdown.admin_key_hash`). The typed key is hashed and compared. Wrong key: refused, Telegram
*⛔ Unlock refused*, each next try waits longer (3 s, 6 s … 60 s). Right key: flag and rules removed, services
re-enabled, **MariaDB then the API** started and health-checked.

**Does the database have its own credentials?** Yes, unchanged by the lock: MariaDB root (no password on Ubuntu:
only the Linux root user, `sudo mariadb`) and the app user the API logs in with. The admin key never logs in to
the database: it only decides whether MariaDB and the API **may run**. (On the test VM the app user is
`ppapp`/`ppapp`; the real backend has its own strong password.)

**Is the admin key one-time?** No. You choose it once and it works for every unlock. You can change it at any time
with `set-key` (below); the old key then stops working. Every way of entering a new key asks it twice.
One key today; a second (e.g. a sealed backup) is a small change if wanted.

**What if it is lost?** It can't be recovered (only the hash exists), but **root on the PC can set a new key**.

**Lost or mistyped admin key? Set a new one on the PC itself** (as root; works while locked):
```bash
SENTINEL_CONFIG=/etc/sentinel/sentinel.json PYTHONPATH=/opt/sentinel python3 -m sentinel.lockdown set-key
SENTINEL_CONFIG=/etc/sentinel/sentinel.json PYTHONPATH=/opt/sentinel python3 -m sentinel.lockdown unlock     # with the NEW key
```
- `set-key` asks the new key **twice** (hidden); if they differ or it is shorter than 12 characters, **nothing
  changes**. Save the key in your password manager first.
- It writes only the new key's hash into `/etc/sentinel/sentinel.json`; the lock stays as it is; the **old key stops
  working at once**. No restart needed.
- Telegram: *🔑 The admin key was changed on the PC*, and the file watcher on the PC reports *"file-change:
  /etc/sentinel/sentinel.json changed"* with a Detach button: that was you, press **Keep connected**. If it was
  not you, someone has root on the PC: press **Detach**.
- Each wrong key makes the next try wait longer (3 s, 6 s … 60 s): normal.
- Don't delete the lock files by hand: the agent puts the lock back within 5 s and reports a *LOCK BREACH*.

**How safe is it?** Not encryption (by choice). It stops: the services coming back by themselves, starts by
mistake, an attacker **without root**, and anyone with only Telegram, the controller or the tunnels. It does not
stop someone with **root on the PC** (they can set a new key or read the files); *"a lost key = data unreadable"*
would need disk or database encryption. Keep the key in the password manager plus one sealed backup copy.

## 14. Live on the REAL PC (since 2026-12-24)
The flow from steps 11-13 now runs on the real PC itself: MariaDB 10.6 (localhost only, database `appdb`, user
`dtuser`), locked on Detach, reboot, unlock with the admin key. Full guide and files:
[deploy/uat/pc-lockdown/README.md](deploy/uat/pc-lockdown/README.md). Demo (about 3 minutes):

| # | Do | Expect |
|---|---|---|
| 1 | `./sentinel status` | all OK, kill switch connected; `ssh pc 'cd /opt/sentinel && SENTINEL_CONFIG=/etc/sentinel/sentinel.json python3 -m sentinel.lockdown status'` → `"locked": false`, mariadb `active/enabled` |
| 2 | Press **Detach** in Telegram | ISOLATION COMPLETE in ~0.5 s, *🔒 database locked … rebooting*; the PC is unreachable ~15 s |
| 3 | `ssh pc 'systemctl is-active mariadb; systemctl start mariadb; systemctl is-active mariadb'` | `inactive` twice: the start is refused |
| 4 | `./sentinel restore` (T2 + T3 keys) | *OK: dev2 answers 200*; MariaDB still `inactive` |
| 5 | On the PC: `... python3 -m sentinel.lockdown unlock` (admin key) | `UNLOCKED: mariadb: running` |
| 6 | `test_appdb.py` (README step 4) | `ALL OK`, the rows from before are still there |

Tested 2026-12-24: locked in 1.06 s, clean InnoDB shutdown, reboot 5 s later, back in 14 s still locked, restore kept
it locked, unlock with the key, data intact. Only `mariadb` is locked so far; the app's service is added once the
app runs on the PC. Telegram admins (may press Detach and mute): `TELEGRAM_ADMIN_IDS` on the proxy, now 2 people.

## If something goes wrong
- **Step 3: no packets.** Reload the page during the 15 seconds, or raise `timeout` to 30.
- **Step 7 or 8: no alert.** On the server that should see it, run
  `journalctl -u sentinel-ids -n 30 | grep -E "ALERT|ERROR"`. Run the scan loop again with more ports (`seq 1 80`).
- **Step 7 alerts arrive but one is missing.** Inside alerts are reported once per program. Run the test again with
  a new name, e.g. `/tmp/xmrig2`.
- **Step 11: `./testpc.sh` says "controller: not running".** Run `./testpc.sh setup` (starts it). Check Docker
  works without sudo (`docker ps`).
- **Step 11: the VM can't be reached.** `virsh -c qemu:///system domstate test-pc`; if `shut off`, start it with
  `virsh -c qemu:///system start test-pc`. The lock survives a power-off.
- **Step 11: Detach does nothing on the VM.** `./testpc.sh ssh 'sudo journalctl -u sentinel-isolation -n 20'`. The
  VM must reach the controller: `./testpc.sh ssh 'curl -s -o /dev/null -w "%{http_code}\n" -X POST
  http://192.168.122.1:9000/api/pull'` → `401` means reachable.
- **Step 11: the VM stays off after Detach.** Only happens on the first reboot after creating the VM (a
  virt-install setting): start it with `virsh -c qemu:///system start test-pc`; later reboots restart normally.
- **Step 11: the log says *NOT rebooted*.** A service did not stop in time; see the journal command above. It is
  still cut off and locked.
- **Step 11: unlock says "the database is not locked".** It was already unlocked; run `./testpc.sh status`.
- **Step 12: the VM t3 stays at "retransmit ... of request".** The office network drops outgoing UDP 443: put the
  laptop on the phone hotspot (the VM retries by itself).
- **Step 12: the VM rebooted right after connecting t3.** It connected while the kill switch was still cut and
  obeyed it: run `SKIP_PC=1 ./sentinel restore`, then t3, then unlock.
- **Step 9: t2 or t3 not up.** Run `restore_all.sh` again. It's safe to repeat.
- **The POS breaks at any point.** On the frontend, run
  `cp /root/app-pos.conf.before-t1 /etc/nginx/conf.d/app-pos.conf && systemctl reload nginx`. This goes back to
  the old path over port 80, but only while Stage D isn't done.
