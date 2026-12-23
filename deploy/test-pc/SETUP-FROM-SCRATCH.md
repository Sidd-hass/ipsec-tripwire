# From scratch, by yourself: test the new Detach flow on the real chain with a VM as the PC

You do every step. At the end, the real **frontend → middleware → proxy** chain sends dev2 traffic to a VM on
your laptop (playing the PC), you press **Detach** in the real Telegram group, the VM **reboots**, its
**backend API and MariaDB stay off**, and only **your admin key** brings them back.

```
browser/curl ─► FRONTEND ─t1─► MIDDLEWARE ─t2─► PROXY ─t3─► test-pc VM (your laptop)
                                                  ╳
                                                real PC: kept out during the test, nothing on it changes
```

## Services and their config files
All files are in this folder, `~/sentinel/deploy/test-pc/`.

### On the VM (test-pc)
| Service | What it does | Config file in the repo | Installed to |
|---|---|---|---|
| **mariadb** | the database (locked at Detach) | `files/dbinit.sql` (test data) | loaded with `mariadb < dbinit.sql` |
| **pp-backend** | test backend API on `127.0.0.1:8000` (reads MariaDB; locked at Detach) | `files/pp-backend.py`, `files/pp-backend.service` | `/opt/pp-backend/app.py`, `/etc/systemd/system/pp-backend.service` |
| **nginx** | answers on the tunnel address `172.31.3.2:443` (where the proxy sends dev2) | `files/nginx-test-pc.conf` | `/etc/nginx/sites-available/test-pc` (+ link in `sites-enabled`) |
| **sentinel-xfrm** | creates the t3 card `ipsec-t3` (172.31.3.2 ↔ 172.31.3.1) | `files/sentinel-xfrm.service` (`__DEV__` = VM card) | `/etc/systemd/system/sentinel-xfrm.service` |
| **strongswan** | the t3 IPsec tunnel to the proxy, UDP 443 | `files/zz-sentinel-port.conf`, `files/t3.conf.template` (`__T3_KEY__` = T3 key) | `/etc/strongswan.d/zz-sentinel-port.conf`, `/etc/swanctl/conf.d/t3.conf` |
| **sentinel-isolation** | the Sentinel agent: on Detach deletes t3.conf, stops + locks MariaDB and pp-backend, reboots; unlock with the admin key | `files/sentinel-isolation.service`, code `../../src/sentinel/`, config made by `make_pc_config.py` from the real PC config + `files/lockdown.json` | `/etc/systemd/system/sentinel-isolation.service`, `/opt/sentinel/sentinel/`, `/etc/sentinel/sentinel.json` |

| **fail2ban** | bans SSH attackers (`sshd`, aggressive) and repeat offenders on every port (`recidive`); the Sentinel agent puts the controller's network-wide bans in `recidive` | `files/jail.local` (the real PC's, + laptop never banned, SSH from the journal), `files/nginx-badbots-sentinel.conf` | `/etc/fail2ban/jail.local`, `/etc/fail2ban/filter.d/` |
| **suricata** | network IDS on the VM's card, Emerging Threats Open rules; alerts in `/var/log/suricata/eve.json` | `files/suricata-setup.sh` (sets HOME_NET + card, downloads the rules) | `/etc/suricata/suricata.yaml`, `/var/lib/suricata/rules/` |
| **sentinel-ids** | the Sentinel IDS agent: Suricata alerts, scan detector, host watch (logins, files, programs, outbound), heartbeat → controller | `files/sentinel-ids.service`, same `/etc/sentinel/sentinel.json` | `/etc/systemd/system/sentinel-ids.service` |

VM creation: `files/user-data.template` (cloud-init: user, SSH key, packages).

### On the proxy (real UAT server)
| Service | Change | File |
|---|---|---|
| **sentinel-controller** | new code: remembers that the PC's database is locked | `../../src/sentinel/controller.py` (backup of the old one first) |
| **sentinel-telegram** | new code: *"database still LOCKED"*, *"Database LOCKED / unlocked"* messages | `../../src/sentinel/telegram_relay.py` (backup first) |

**Middleware, frontend, real PC: nothing changes.**

**Every new laptop terminal:** set these two first (each terminal forgets them):
```bash
VMIP=$(virsh -c qemu:///system domifaddr test-pc | grep -oE '192\.168\.122\.[0-9]+'); echo "VM: $VMIP"
tvm() { ssh -i ~/.ssh/sentinel_ed25519 sentinel-admin@"$VMIP" "$@"; }
```

**Where each block runs:** **Laptop** (terminal on your laptop), **VM** (`tvm`, then `sudo -i`), **Proxy**
(`ssh proxy`). **Have ready:** the T3 key. Never show keys on screen.

---

## A. The VM

### 1. Laptop: start clean (only if a `test-pc` VM already exists)
```bash
virsh -c qemu:///system destroy test-pc 2>/dev/null; virsh -c qemu:///system undefine test-pc --remove-all-storage
rm -rf ~/sentinel/deploy/test-pc/.state
```

### 2. Laptop: create the VM from the local Ubuntu cloud image
```bash
cd ~/sentinel/deploy/test-pc && mkdir -p .state && chmod 700 .state
sed "s|__SSH_PUBKEY__|$(cat ~/.ssh/sentinel_ed25519.pub)|" files/user-data.template > .state/user-data
IMG=~/sentinel-lab-archive/iso/ubuntu-26.04-server-cloudimg-amd64.img
virsh -c qemu:///system vol-create-as sentinel-images test-pc.qcow2 $(stat -c %s $IMG) --format qcow2
virsh -c qemu:///system vol-upload --pool sentinel-images test-pc.qcow2 $IMG
virsh -c qemu:///system vol-resize --pool sentinel-images test-pc.qcow2 20G
virt-install --name test-pc --memory 2048 --vcpus 2 --disk vol=sentinel-images/test-pc.qcow2,bus=virtio --import \
  --osinfo detect=on,require=off --network network=default,model=virtio --cloud-init user-data=.state/user-data \
  --graphics none --noautoconsole
```
Wait 1–2 minutes, then:
```bash
virsh -c qemu:///system domifaddr test-pc                  # e.g. 192.168.122.159
VMIP=192.168.122.159                                        # ← yours
tvm() { ssh -i ~/.ssh/sentinel_ed25519 sentinel-admin@"$VMIP" "$@"; }     # "vm" is taken by mgetty on this laptop
tvm 'cloud-init status --wait; systemctl is-active mariadb nginx'      # status: done / active active
```

### 3. Laptop: reboot the VM once
A new VM's **first** reboot powers it off (a virt-install setting). Do it now so the test reboot restarts it:
```bash
tvm 'sudo reboot'; sleep 20; virsh -c qemu:///system start test-pc 2>/dev/null; sleep 30; tvm uptime
```

### 4. Laptop → VM: copy all the files
```bash
cd ~/sentinel
scp -i ~/.ssh/sentinel_ed25519 deploy/test-pc/files/* sentinel-admin@$VMIP:/tmp/
tar -C src --exclude=__pycache__ -cz sentinel | tvm 'sudo mkdir -p /opt/sentinel && sudo tar -C /opt/sentinel -xz'
```
From here, steps 5–9 run **on the VM as root** (`tvm`, then `sudo -i`, then `cd /tmp`).

---

## B. Inside the VM

### 5. VM: database + backend API
```bash
cd /tmp                                                      # the copied files are here
mariadb < dbinit.sql
install -D -m 644 pp-backend.py /opt/pp-backend/app.py
install -m 644 pp-backend.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now pp-backend
curl -s http://127.0.0.1:8000/api/items                     # {"items": [... gold ring 22k ...]}
```

### 6. VM: the t3 card
```bash
cd /tmp                                                      # the copied files are here
DEV=$(ip route show default | awk '{print $5}'); echo $DEV
sed "s/__DEV__/$DEV/" sentinel-xfrm.service > /etc/systemd/system/sentinel-xfrm.service
systemctl daemon-reload && systemctl enable --now sentinel-xfrm
ip -4 addr show ipsec-t3 | grep inet                        # 172.31.3.2 peer 172.31.3.1/32
```

### 7. VM: strongSwan on port 443
```bash
cd /tmp                                                      # the copied files are here
install -m 644 zz-sentinel-port.conf /etc/strongswan.d/
systemctl enable strongswan && systemctl restart strongswan
ss -lunp | grep ':443 '                                     # charon on 443
```

### 8. VM: the t3 config (type the T3 key, hidden)
```bash
cd /tmp                                                      # the copied files are here
read -rsp "T3 key: " K; echo
sed "s/__T3_KEY__/$K/" t3.conf.template > /etc/swanctl/conf.d/t3.conf; unset K
chmod 600 /etc/swanctl/conf.d/t3.conf
```
Keep `/tmp/t3.conf.template`: you need it again in step 16. **Don't load it yet** (step 13 does).

### 9. VM: nginx on the tunnel address + the Sentinel unit
```bash
cd /tmp                                                      # the copied files are here
install -m 644 nginx-test-pc.conf /etc/nginx/sites-available/test-pc
ln -sf /etc/nginx/sites-available/test-pc /etc/nginx/sites-enabled/test-pc
rm -f /etc/nginx/sites-enabled/default
nginx -t && systemctl restart nginx
curl -s http://172.31.3.2:443/api/items                     # items
install -m 644 sentinel-isolation.service /etc/systemd/system/ && systemctl daemon-reload
```
(`sentinel-isolation` is started in step 13, once its config is there.)

---

## C. Keys and config

### 10. Laptop: your admin key
Choose an admin key (a long passphrase, at least 12 characters, keep it in your password manager). Make its hash
(you type the key twice, hidden; only the hash is printed):
```bash
cd ~/sentinel && SENTINEL_CONFIG=/dev/null PYTHONPATH=src python3 -m sentinel.lockdown hash
```
Copy the printed `pbkdf2_sha256$...` line. (Later, to change the key or if it is lost: `set-key` on the VM, see
`RUN-THE-TEST.md` step 10.)

### 11. Laptop → VM: the Sentinel config (the real PC's + `files/lockdown.json` with your hash)
```bash
cd ~/sentinel/deploy/test-pc && python3 make_pc_config.py          # paste the HASH when asked
scp -i ~/.ssh/sentinel_ed25519 .state/pc-real.json sentinel-admin@$VMIP:/tmp/sentinel.json
tvm 'sudo install -d -m 700 /etc/sentinel /var/lib/sentinel && sudo install -m 600 /tmp/sentinel.json /etc/sentinel/sentinel.json && rm /tmp/sentinel.json'
```

---

### 12. VM: security services, the same as the real PC (fail2ban, Suricata, Sentinel IDS agent)
**Needs the phone hotspot:** the office firewall (Sophos) re-signs HTTPS, so the rule download is refused there.
On the VM as root, in `/tmp` (the files from step 4):
```bash
cd /tmp
install -m 644 jail.local /etc/fail2ban/jail.local
install -m 644 nginx-badbots-sentinel.conf /etc/fail2ban/filter.d/
fail2ban-client -t && systemctl enable fail2ban && systemctl restart fail2ban
fail2ban-client status                                   # Jail list: recidive, sshd
bash suricata-setup.sh                                   # HOME_NET + card, ET Open rules, starts suricata
grep "rules successfully loaded" /var/log/suricata/suricata.log | tail -1   # tens of thousands of rules
install -m 644 sentinel-ids.service /etc/systemd/system/ && systemctl daemon-reload && systemctl enable --now sentinel-ids
journalctl -u sentinel-ids -n 10 --no-pager -o cat       # "IDS agent running on node pc", host watch learning 900 s
```
Your SSH logins to the VM (key `sentinel_ed25519`, from the laptop 192.168.122.1) are admin logins, not alerts
(`make_pc_config.py` adds them). The lock's own enable/disable of MariaDB and the API is not reported as a file
change.

## D. Next: run the test
The VM is ready. The proxy already runs the new controller + Telegram relay (installed 2026-12-23; their files are
`src/sentinel/controller.py` and `src/sentinel/telegram_relay.py`).

Continue with **[RUN-THE-TEST.md](RUN-THE-TEST.md)**: it connects the VM to the real chain in the real PC's
place, presses Detach, checks the reboot + lock, restores and unlocks with your admin key, and gives t3 back to
the real PC at the end.

Before you start: put the laptop on the **phone hotspot** (the office network blocks outgoing UDP 443).
