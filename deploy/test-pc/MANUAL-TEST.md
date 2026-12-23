# Manual test: new Detach flow on the KVM VM "test-pc"

You do every step by hand. Nothing here touches the UAT servers. The VM plays the PC: MariaDB + a test backend +
the new Sentinel agent. The **real controller** runs on your laptop (in Docker) and plays the proxy; Telegram is
replaced by a log file. The VM reboots for real.

```
laptop:  controller (Docker, 192.168.122.1:9000)  ◄── asks "should I cut?" every 0.5 s ──  VM test-pc (192.168.122.x)
                                                                                         MariaDB + backend + agent
```

Run each block where its heading says: **Laptop** or **VM**. All laptop commands start in `~/sentinel`.

---

## Part 1: setup (once)

### 1.1 Laptop: the VM
Skip this if `virsh -c qemu:///system list --all` already shows `test-pc`.

Create it from the local Ubuntu cloud image (no download):
```bash
cd ~/sentinel/deploy/test-pc && mkdir -p .state && chmod 700 .state
IMG=~/sentinel-lab-archive/iso/ubuntu-26.04-server-cloudimg-amd64.img
virsh -c qemu:///system vol-create-as sentinel-images test-pc.qcow2 $(stat -c %s $IMG) --format qcow2
virsh -c qemu:///system vol-upload --pool sentinel-images test-pc.qcow2 $IMG
virsh -c qemu:///system vol-resize --pool sentinel-images test-pc.qcow2 20G
cat > .state/user-data <<EOF
#cloud-config
hostname: test-pc
users:
  - name: sentinel-admin
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    shell: /bin/bash
    lock_passwd: true
    ssh_authorized_keys:
      - $(cat ~/.ssh/sentinel_ed25519.pub)
ssh_pwauth: false
package_update: true
packages: [mariadb-server, python3-pymysql, curl]
EOF
virt-install --name test-pc --memory 2048 --vcpus 2 --disk vol=sentinel-images/test-pc.qcow2,bus=virtio --import \
  --osinfo detect=on,require=off --network network=default,model=virtio --cloud-init user-data=.state/user-data \
  --graphics none --noautoconsole
```
Wait about a minute, then get its address:
```bash
virsh -c qemu:///system domifaddr test-pc          # e.g. 192.168.122.159
```
> **Important, once after creating the VM:** its first reboot powers it **off** (a virt-install install-phase
> setting). Reboot it once by hand so later reboots really restart it:
> `ssh -i ~/.ssh/sentinel_ed25519 sentinel-admin@<VM-IP> sudo reboot` (if it stays off:
> `virsh -c qemu:///system start test-pc`).

Make a shortcut for the rest of this guide (replace the address):
```bash
VMIP=192.168.122.159
tvm() { ssh -i ~/.ssh/sentinel_ed25519 sentinel-admin@"$VMIP" "$@"; }     # "vm" is taken by mgetty
```

### 1.2 Laptop: your admin key
Choose an admin key (a long passphrase; keep it in your password manager). Make its hash: you type the key
hidden, only the hash is printed:
```bash
cd ~/sentinel && SENTINEL_CONFIG=/dev/null PYTHONPATH=src python3 -m sentinel.lockdown hash
```
Copy the printed line (`pbkdf2_sha256$...`). The VM stores only this hash, never the key.

### 1.3 Laptop: config for the VM and the controller
Make a shared secret and two tokens, and write both config files (replace `PASTE_HASH_HERE`):
```bash
cd ~/sentinel/deploy/test-pc
SECRET=$(openssl rand -hex 32); ADMIN=$(openssl rand -hex 24); RELAY=$(openssl rand -hex 24)
cat > .state/pc.json <<EOF
{"node": "pc", "shared_secret": "$SECRET", "controller": {"host": "192.168.122.1", "port": 9000},
 "ids": {"spool_file": "/var/lib/sentinel/alert-spool.jsonl"},
 "isolation_agent": {"role": "pc", "pull": true, "pull_every": 0.5, "state_file": "/var/lib/sentinel/isolation.json",
   "ipsec": [{"name": "t3", "conf": "/etc/swanctl/conf.d/t3.conf", "ike": "t3", "child": "t3-child", "initiate": false, "cut": true}],
   "lockdown": {"services": ["mariadb", "pp-backend"], "reboot": true, "reboot_delay": 5,
     "admin_key_hash": "PASTE_HASH_HERE",
     "checks": {"mariadb": "mariadb-admin ping --silent", "pp-backend": "curl -sf http://127.0.0.1:8000/api/health"}}}}
EOF
cat > .state/ctrl.json <<EOF
{"node": "proxy", "shared_secret": "$SECRET", "admin_token": "$ADMIN", "relay_token": "$RELAY",
 "controller": {"host": "0.0.0.0", "bind": "0.0.0.0", "port": 9000, "state_file": "/data/controller.json"},
 "notify": {"relay_url": "http://127.0.0.1:9300"},
 "isolation": {"targets": {}, "pull_targets": ["pc"], "required": ["pc"], "pull_wait_seconds": 3, "deadline_seconds": 5},
 "policy": {"mode": "manual", "auto_ban": false, "heartbeat_nodes": [], "release_quiet_seconds": 5}}
EOF
chmod 600 .state/*.json
python3 -m json.tool .state/pc.json >/dev/null && python3 -m json.tool .state/ctrl.json >/dev/null && echo "both configs OK"
```

### 1.4 Laptop: start the controller
```bash
cd ~/sentinel/deploy/test-pc && mkdir -p .state/ctrl
docker image inspect sentinel-pc-sim:22.04 >/dev/null 2>&1 || docker build -t sentinel-pc-sim:22.04 ../pc-sim
docker rm -f testpc-ctrl 2>/dev/null
docker run -d --name testpc-ctrl -p 192.168.122.1:9000:9000 \
  -e SENTINEL_CONFIG=/etc/sentinel/sentinel.json -e PYTHONUNBUFFERED=1 -e PYTHONPATH=/opt/sentinel \
  -v ~/sentinel/src/sentinel:/opt/sentinel/sentinel:ro -v $PWD/.state/ctrl.json:/etc/sentinel/sentinel.json:ro \
  -v ~/sentinel/deploy/pc-sim/files/fake_relay.py:/opt/fake_relay.py:ro \
  -v ~/sentinel/deploy/pc-sim/files/ctrl-entry.sh:/opt/ctrl-entry.sh:ro \
  -v $PWD/.state/ctrl:/data --entrypoint bash sentinel-pc-sim:22.04 /opt/ctrl-entry.sh
docker logs testpc-ctrl | tail -2        # "controller on 0.0.0.0:9000 isolated=False mode=manual"
```
Two helpers for talking to the controller (they read the tokens from the file; nothing is shown on screen):
```bash
tok() { python3 -c "import json;print(json.load(open('$HOME/sentinel/deploy/test-pc/.state/ctrl.json'))['$1'])"; }
ctl() { docker exec testpc-ctrl curl -s -X POST -H "Authorization: Bearer $(tok $1)" -H "Content-Type: application/json" -d "${3:-{\}}" http://127.0.0.1:9000$2; echo; }
```

### 1.5 Laptop → VM: install the backend and Sentinel
```bash
cd ~/sentinel
tar -C src --exclude=__pycache__ -cz sentinel | tvm 'sudo mkdir -p /opt/sentinel && sudo rm -rf /opt/sentinel/sentinel && sudo tar -C /opt/sentinel -xz'
scp -i ~/.ssh/sentinel_ed25519 deploy/pc-sim/files/{pp-backend.py,dbinit.sql,pp-backend.service,sentinel-isolation.service} \
    deploy/test-pc/.state/pc.json sentinel-admin@$VMIP:/tmp/
```
**VM** (`tvm` to log in):
```bash
sudo install -d -m 700 /etc/sentinel /var/lib/sentinel
sudo install -m 600 /tmp/pc.json /etc/sentinel/sentinel.json
sudo install -D -m 644 /tmp/pp-backend.py /opt/pp-backend/app.py
sudo install -m 644 /tmp/pp-backend.service /tmp/sentinel-isolation.service /etc/systemd/system/
sudo mariadb < /tmp/dbinit.sql                                     # test database + 2 items
sudo mkdir -p /etc/swanctl/conf.d && echo "dummy t3 tunnel config (test)" | sudo tee /etc/swanctl/conf.d/t3.conf
rm -f /tmp/pc.json /tmp/pp-backend.py /tmp/dbinit.sql /tmp/*.service
sudo systemctl daemon-reload
sudo systemctl enable --now pp-backend sentinel-isolation
sudo journalctl -u sentinel-isolation -n 3 --no-pager             # "database lockdown armed ... (unlocked)"
curl -s http://127.0.0.1:8000/api/items                            # {"items": [... gold ring 22k ...]}
```
The `t3.conf` here is a dummy: the VM has no real tunnel. It shows the tunnel config being deleted at Detach.

---

## Part 2: the test

### 2.1 VM: normal state
```bash
systemctl is-active mariadb pp-backend                             # active active
curl -s http://127.0.0.1:8000/api/items                            # items
ls /etc/swanctl/conf.d/                                            # t3.conf
```
Optional, keep writing to the database during the cut (to check no data is lost):
```bash
sudo mariadb ppdb -e "DROP TABLE IF EXISTS writes; CREATE TABLE writes (id INT PRIMARY KEY AUTO_INCREMENT, ts DATETIME(3))"
sudo rm -f /root/ok.txt
sudo nohup bash -c 'while true; do mariadb ppdb -e "INSERT INTO writes (ts) VALUES (NOW(3))" 2>/dev/null && echo ok >> /root/ok.txt; done' >/dev/null 2>&1 &
```

### 2.2 Laptop: press Detach
This is exactly the call the Telegram Detach button makes (relay token):
```bash
ctl relay_token /api/isolate '{"reason":"manual test","by":"me"}'          # {"isolating": true}
```
Watch the VM go down and come back (Ctrl-C when it answers again, about 30-60 s):
```bash
while true; do ttvm 'uptime -s' 2>/dev/null || echo "down"; sleep 3; done
```
What Telegram would have shown:
```bash
docker exec testpc-ctrl cat /data/telegram.log
```
**Expect:** *🔒 The main backend is now cut off* (PC: *closed the encrypted tunnel; stopping the backend +
MariaDB, locking them (admin key needed), then rebooting*), then *🔒 Database LOCKED on the PC … rebooting*.

### 2.3 VM: after the reboot, everything stays locked
```bash
uptime -s                                                          # a new boot time
ls /etc/swanctl/conf.d/                                            # empty: t3.conf DELETED
systemctl is-active mariadb pp-backend                             # inactive inactive
curl -s -m 3 http://127.0.0.1:8000/api/items || echo "no answer"   # no answer
sudo SENTINEL_CONFIG=/etc/sentinel/sentinel.json PYTHONPATH=/opt/sentinel python3 -m sentinel.lockdown status
```
Try to start the database without the key:
```bash
sudo systemctl start mariadb; systemctl is-active mariadb          # inactive
sudo journalctl -u mariadb -n 1 --no-pager                         # "skipped, unmet condition check ..."
```
Optional, as an intruder with root, remove the lock rule and start it:
```bash
sudo rm /etc/systemd/system/mariadb.service.d/zz-sentinel-lock.conf; sudo systemctl daemon-reload; sudo systemctl start mariadb
sleep 8; systemctl is-active mariadb                               # inactive again: Sentinel stopped it
```
Laptop: `docker exec testpc-ctrl cat /data/telegram.log` → *🚫 Someone tried to start the locked database*
(it arrives when the connection is back, see 2.4).

### 2.4 Laptop: bring the "tunnel" back. The database stays locked
```bash
tvm 'echo "dummy t3 tunnel config (test)" | sudo tee /etc/swanctl/conf.d/t3.conf'      # as restore_all.sh would
docker exec testpc-ctrl curl -s -H "Authorization: Bearer $(tok admin_token)" http://127.0.0.1:9000/api/state | python3 -c "import sys,json;d=json.load(sys.stdin);print([i['id'] for i in d['incidents'] if i['status']=='open'])"
ctl admin_token /api/incidents/<ID>/resolve '{"note":"manual test"}'                 # the id printed above
ctl admin_token /api/release '{"force":true}'                                         # {"released": true, ...}
```
**Expect:** Telegram log: *🔓 The main backend is connected again … 🔒 The PC's database is still LOCKED*.
VM: `systemctl is-active mariadb` → still `inactive`.

### 2.5 VM: unlock with your admin key
```bash
sudo SENTINEL_CONFIG=/etc/sentinel/sentinel.json PYTHONPATH=/opt/sentinel python3 -m sentinel.lockdown unlock
```
It asks `admin key:` (hidden).
- **Wrong key first** (to see it refused): `NOT unlocked: wrong admin key` after a short delay; Telegram log
  *⛔ Unlock refused*.
- **Your admin key:** `UNLOCKED: mariadb: running; pp-backend: running`; Telegram log *🔓 Database unlocked*.

Check:
```bash
systemctl is-active mariadb pp-backend                             # active active
curl -s http://127.0.0.1:8000/api/items                            # items again
```
If you did the optional writes in 2.1:
```bash
echo "client OK: $(sudo wc -l < /root/ok.txt)  rows: $(sudo mariadb -N ppdb -e 'SELECT COUNT(*) FROM writes')"
sudo mariadb ppdb -e "CHECK TABLE writes"
```
**Expect:** rows equal to client OK (or 1 more), `status OK`.

---

## Part 3: after the test
- Run Part 2 again any time (the VM is back to normal after 2.5).
- Stop the controller: `docker rm -f testpc-ctrl`. Shut the VM down: `virsh -c qemu:///system shutdown test-pc`.
- Delete everything: `virsh -c qemu:///system undefine test-pc --remove-all-storage` and
  `rm -rf ~/sentinel/deploy/test-pc/.state`.

## If something goes wrong
- **Detach does nothing on the VM.** VM: `sudo journalctl -u sentinel-isolation -n 20`. It must reach the
  controller: `curl -s -o /dev/null -w "%{http_code}\n" -X POST http://192.168.122.1:9000/api/pull` → `401`
  (reachable). Anything else: is `testpc-ctrl` running (`docker ps`)?
- **The VM stays off after Detach.** It was its first reboot after creation (see 1.1): `virsh -c qemu:///system
  start test-pc`. The lock still holds (tested).
- **`NOT unlocked: the database is not locked`.** It is already unlocked.
- **The VM did not reboot and the log says *NOT rebooted*.** A service did not stop in time; see
  `sudo journalctl -u sentinel-isolation -n 20`. It is still cut off and locked.

`./testpc.sh` in this folder does all of the above in one command each (`setup`, `status`, `detach`, `restore`,
`unlock`, `telegram`), if you want the quick way later.
