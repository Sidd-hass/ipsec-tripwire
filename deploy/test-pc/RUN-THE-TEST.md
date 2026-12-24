# Run the test: real chain + test VM as the PC (start here after a Detach)

> **Since 2026-12-24 the real PC itself runs this flow** (MariaDB + lock): see
> [../uat/pc-lockdown/README.md](../uat/pc-lockdown/README.md). This page is for testing with the VM only. The VM is
> now off t3 (step 11 done); to use it again, redo step 9 and `systemctl enable --now strongswan sentinel-isolation`.

**Where you are:** you pressed Detach, so the chain is cut: middleware t2, proxy t2/t3 and the real PC's t3 are
deleted. The VM `test-pc` is already set up (MariaDB, test API, nginx on 172.31.3.2:443, t3 config, Sentinel
agent with your admin key's hash). The proxy already runs the new controller and Telegram relay.

**VM not built yet?** Do [SETUP-FROM-SCRATCH.md](SETUP-FROM-SCRATCH.md) first.
**Chain connected (not cut) and the real PC on t3?** Press **Detach** in Telegram once first: the real PC deletes
its t3 (it has no lockdown yet, so it does not reboot). Then start at step 1.
**Laptop on the phone hotspot:** the office network blocks outgoing UDP 443.

**The idea:** reconnect the chain **without the real PC** (`SKIP_PC=1` leaves its t3 deleted, so it stays cut and
untouched) and let the VM take t3 instead. Then Detach again and watch the new flow on the VM.

```
curl ─► FRONTEND ─t1─► MIDDLEWARE ─t2─► PROXY ─t3─► test-pc VM (your laptop)
                                          real PC: stays cut (its t3 stays deleted)
```

## How the new Detach works (the exact trigger)
1. **Telegram:** you press **🔴 Detach backend** (or send `/detach <reason>`). The relay on the proxy asks the
   controller (`/api/isolate`, proxy `:9000`) to cut.
2. **Controller (proxy):** orders the cut. The middleware deletes **t2**. The PC (here: the VM) asks the controller
   every 0.5 s through t3 *"should I cut?"*; the controller **waits up to 3 s for the PC's answer before the proxy
   closes t3**, so the PC always gets the order.
3. **PC agent (`sentinel-isolation`):**
   1. deletes `/etc/swanctl/conf.d/t3.conf` and unloads t3;
   2. **locks**: writes the flag `/var/lib/sentinel/db-locked`, adds to `mariadb` and `pp-backend` a systemd rule
      *"only start if that flag does not exist"* (`/etc/systemd/system/<unit>.service.d/zz-sentinel-lock.conf`),
      and disables + stops them: **API first, then MariaDB** (MariaDB shuts down cleanly, flushing its data);
   3. waits until both have really stopped (up to 5 min). If one won't stop, it does **not** reboot (safe for writes);
   4. answers the controller, then **reboots after 5 s**.
4. **Proxy:** deletes its own t2/t3. The site (dev1) keeps working.
5. **After the reboot:** systemd **skips** MariaDB and the API (the flag exists), and the agent re-stops anything that
   gets started (checks every 5 s, reports it to Telegram).
6. **Restoring the tunnels does not unlock.** Only the **admin key** does: it is checked against the stored hash
   (PBKDF2), then the flag and rules are removed and MariaDB, then the API, are started and health-checked.
   A wrong key is refused, reported to Telegram, and slows down every next try.

---

## Every new laptop terminal, first
```bash
cd ~/sentinel
VMIP=$(virsh -c qemu:///system domifaddr test-pc | grep -oE '192\.168\.122\.[0-9]+'); echo "VM: $VMIP"
tvm() { ssh -i ~/.ssh/sentinel_ed25519 sentinel-admin@"$VMIP" "$@"; }
```

## 1. Laptop: check where you are
```bash
./sentinel status                    # Kill switch: CUT
tvm 'for u in mariadb pp-backend nginx sentinel-xfrm sentinel-isolation; do echo "$u $(systemctl is-active $u)"; done; sudo test -f /var/lib/sentinel/db-locked && echo DB LOCKED || echo DB unlocked'
```
All `active`, `DB unlocked`. (If `DB LOCKED`: unlock it first with step 9.)

Keep a copy of the t3 template on the VM (`/tmp` is emptied at reboot):
```bash
tvm 'sudo cp /tmp/t3.conf.template /root/ 2>/dev/null; sudo ls /root/t3.conf.template'
```
If it is missing: `scp -i ~/.ssh/sentinel_ed25519 deploy/test-pc/files/t3.conf.template sentinel-admin@$VMIP:/tmp/` and repeat.

## 2. Laptop: reconnect the chain, real PC left out
```bash
SKIP_PC=1 ./sentinel restore         # asks the T2 and T3 keys (hidden)
```
It reconnects t2 (middleware), resolves + releases the kill switch, rebuilds t2/t3 on the proxy, and prints
`3/4 PC: SKIPPED`. Its final dev2 check may say *NOT reachable yet*: right, the VM is not on t3 yet (next step).

## 3. VM: bring t3 up (only after step 2: the kill switch must be released first)
```bash
tvm
sudo swanctl --load-all
sudo swanctl --initiate --child t3-child          # ends with "initiate completed successfully"
ping -c 3 172.31.3.1                              # the proxy, through t3
sudo systemctl restart sentinel-isolation
sudo journalctl -u sentinel-isolation -n 5 --no-pager -o cat     # "database lockdown armed ... (unlocked)", pull mode
exit
```

## 4. Laptop: the real chain reaches the VM
```bash
curl -s -H "Host: chain.middleware.internal" http://203.0.113.10/api/items        # the VM's items (gold ring 22k ...)
curl -s -o /dev/null -w "dev1: %{http_code}\n" http://203.0.113.10/api/method/ping  # 200
./sentinel status                    # Kill switch: connected. pc row says t3-DOWN: that is the REAL PC, expected
```

## 5. VM (optional): keep writing to the database during the cut
```bash
tvm 'sudo mariadb ppdb -e "DROP TABLE IF EXISTS writes; CREATE TABLE writes (id INT PRIMARY KEY AUTO_INCREMENT, ts DATETIME(3))"; sudo rm -f /root/ok.txt'
tvm 'sudo nohup bash -c "while true; do mariadb ppdb -e \"INSERT INTO writes (ts) VALUES (NOW(3))\" 2>/dev/null && echo ok >> /root/ok.txt; done" >/dev/null 2>&1 &'
```

## 6. Telegram: press Detach
Press **🔴 Detach backend** on any alert, or send **`/detach test`**.

**Telegram:** *🔒 The main backend is now cut off*: Middleware t2 closed; Proxy tunnels closed; PC: *closed the
encrypted tunnel; stopping the backend + MariaDB, locking them (admin key needed), then rebooting*.

## 7. Laptop: watch it
```bash
while true; do tvm 'uptime -s' 2>/dev/null || echo "VM down (rebooting)"; sleep 3; done      # Ctrl-C once it is back
curl -s -m 5 -o /dev/null -w "dev2: %{http_code}\n" -H "Host: chain.middleware.internal" http://203.0.113.10/api/items   # 502/000: cut
curl -s -o /dev/null -w "dev1: %{http_code}\n" http://203.0.113.10/api/method/ping                                        # 200: site fine
```

## 8. VM: after the reboot, everything is off and locked
```bash
tvm
uptime                                           # booted a minute ago
sudo ls /etc/swanctl/conf.d/                     # empty: t3.conf deleted
systemctl is-active mariadb pp-backend           # inactive inactive
curl -s -m 3 http://127.0.0.1:8000/api/items || echo "API: no answer"
sudo systemctl start mariadb; systemctl is-active mariadb    # still inactive: systemd skips it (flag exists)
sudo SENTINEL_CONFIG=/etc/sentinel/sentinel.json PYTHONPATH=/opt/sentinel python3 -m sentinel.lockdown status
exit
```

## 9. Reconnect the tunnels (the database stays locked)
**Laptop:**
```bash
SKIP_PC=1 ./sentinel restore         # T2 + T3 keys
```
**VM:** t3 back from the template, with the T3 key:
```bash
tvm
sudo -i
read -rsp "T3 key: " K; echo
sed "s/__T3_KEY__/$K/" /root/t3.conf.template > /etc/swanctl/conf.d/t3.conf; unset K; chmod 600 /etc/swanctl/conf.d/t3.conf
swanctl --load-all && swanctl --initiate --child t3-child && ping -c 2 172.31.3.1
```
**Telegram:** *🔓 The main backend is connected again … 🔒 The PC's database is still LOCKED*, and (late, sent
now that t3 is back) *🔒 Database LOCKED on the PC*.
**Laptop:** `curl -s -o /dev/null -w "%{http_code}\n" -H "Host: chain.middleware.internal" http://203.0.113.10/api/items` → **502** (the VM answers, its API is locked).

## 10. VM: unlock with the admin key (still as root on the VM)
```bash
SENTINEL_CONFIG=/etc/sentinel/sentinel.json PYTHONPATH=/opt/sentinel python3 -m sentinel.lockdown unlock
```
1. Type a **wrong** key first → `NOT unlocked: wrong admin key`; Telegram *⛔ Unlock refused*.
2. Run it again with **your admin key** → `UNLOCKED: mariadb: running; pp-backend: running`; Telegram *🔓 Database unlocked*.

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

**Laptop:**
```bash
curl -s -H "Host: chain.middleware.internal" http://203.0.113.10/api/items        # items again, through the real chain
tvm 'echo "client OK: $(sudo sh -c "wc -l < /root/ok.txt")  rows: $(sudo mariadb -N ppdb -e "SELECT COUNT(*) FROM writes")"'   # if you did step 5: equal (or rows 1 more)
```
**Test passed.** Repeat from step 6 as often as you like.

---

## 11. Done: give t3 back to the real PC
**VM:** take it off t3 so it does not fight the real PC:
```bash
tvm 'sudo swanctl --terminate --ike t3 --force; sudo rm -f /etc/swanctl/conf.d/t3.conf; sudo systemctl disable --now sentinel-isolation strongswan'
```
**Laptop:** a normal restore (without `SKIP_PC`) puts the real PC's t3 back:
```bash
./sentinel restore                   # T2 + T3 keys; ends with "OK: dev2 answers 200 through t2 + t3"
./sentinel status                    # all OK, Kill switch connected
```
To test again later: `tvm 'sudo systemctl enable --now strongswan sentinel-isolation'`, then from step 1.

## If something goes wrong
- **Step 3 `initiate` fails:** `tvm 'sudo journalctl -u strongswan -n 30 --no-pager -o cat'`. `AUTHENTICATION_FAILED` =
  the VM's t3.conf has a wrong T3 key: redo the t3.conf lines from step 9. *No response* = step 2 did not rebuild
  the proxy's t3: run `SKIP_PC=1 ./sentinel restore` again.
- **The VM rebooted right after step 3:** you brought t3 up while the kill switch was still cut, so the VM obeyed
  the cut. Fine: do step 9 → 10, then go on.
- **Step 6, the VM does not reboot:** `tvm 'sudo journalctl -u sentinel-isolation -n 20 --no-pager -o cat'`. It says
  *NOT rebooting* if a service did not stop in time (by design); else it could not reach the controller (`ping 172.31.3.1`).
- **The VM stays powered off after the reboot:** `virsh -c qemu:///system start test-pc` (the lock holds).
- **Unlock says "not locked":** it is already unlocked.
- **Unlock keeps saying "wrong admin key" with the right key:** set a new one with `set-key` (step 10, *Lost or
  mistyped admin key?*).
