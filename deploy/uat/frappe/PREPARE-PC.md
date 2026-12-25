# Phase 1: prepare the real PC for Frappe

> **For v16 use INSTALL-V16.md** (Node 24, uv + Python 3.14, bench via uv). Steps 1, 2, 4, 5 here are done.

Ubuntu 22.04, Python 3.10, 8 GB RAM, 4 CPUs, MariaDB 10.6 (localhost only) already there. This phase installs only
what Frappe needs; no Frappe site yet (phase 2), no nginx change (phase 3), no lock change (phase 4).
**No firewall change**: everything new listens on 127.0.0.1 only.

**Before you start**
- Know dev2's Frappe/ERPNext version (Frappe Cloud → the site → *Apps*). These steps are for **v15**
  (Python 3.10 is enough). For **v16**, newer Python and Node are needed than Ubuntu 22.04 has: stop and adjust.
- Telegram will report file changes and new services on the PC during the install: that is you.
- PC not isolated (`./sentinel status` → connected), so the lock does not fight you.
- Type the lines **one at a time**, as root on the PC (`ssh pc`, then `sudo -i` if needed), and `cd /tmp` first.
- **Run this first in the same shell:** `export NEEDRESTART_MODE=l`. Without it, every `apt-get install` makes
  needrestart restart nginx, the DNS resolver and the Sentinel agents all at once. On 2026-12-24 that made nginx
  fail (*host not found in upstream*, DNS was restarting at that moment) and dev2 went down until
  `systemctl start nginx`. With `l` it only lists what should be restarted.
- **If nginx is down after a step:** `nginx -t && systemctl start nginx`.

## 1. System packages
```bash
cd /tmp
apt-get update
apt-get install -y git curl cron build-essential pkg-config python3-dev python3-venv python3-pip pipx \
  libmariadb-dev libffi-dev libssl-dev redis-server xvfb fontconfig libxrender1 libxext6 xfonts-75dpi xfonts-base
```
Check: `git --version; redis-server --version; pipx --version`

## 2. Redis: local only, and not as the system service
Frappe starts its own Redis (cache + job queue, own ports) from the bench folder; the Ubuntu one is not used.
```bash
ss -ltnp | grep 6379                      # 127.0.0.1:6379 only (Ubuntu default)
systemctl disable --now redis-server      # bench runs its own
```

## 3. Node.js + Yarn (Frappe builds its web assets with them)
v15 needs Node 18 or newer; use the current LTS that v15 supports (20 at the time of writing; check the v15 notes).
```bash
cd /tmp
curl -fsSL https://deb.nodesource.com/setup_20.x -o nodesource_setup.sh
less nodesource_setup.sh                  # read it: it adds the NodeSource apt repository
bash nodesource_setup.sh
apt-get install -y nodejs
npm install -g yarn
```
Check: `node -v` (v20.x), `yarn -v`

## 4. wkhtmltopdf with patched Qt (PDF prints: invoices, reports)
The Ubuntu package is the unpatched one and gives broken PDFs: use the official build for 22.04 (jammy).
```bash
cd /tmp
curl -fLO https://github.com/wkhtmltopdf/packaging/releases/download/0.12.6.1-2/wkhtmltox_0.12.6.1-2.jammy_amd64.deb
apt-get install -y ./wkhtmltox_0.12.6.1-2.jammy_amd64.deb
```
Check: `wkhtmltopdf --version` → `wkhtmltopdf 0.12.6.1 (with patched qt)`

## 5. MariaDB settings for Frappe
File in this folder: `60-frappe.cnf` (utf8mb4 + unicode collation, buffer pool 2 GB). From the laptop:
```bash
scp ~/sentinel/deploy/uat/frappe/60-frappe.cnf pc:/tmp/
```
On the PC:
```bash
install -m 644 /tmp/60-frappe.cnf /etc/mysql/mariadb.conf.d/60-frappe.cnf
systemctl restart mariadb
mariadb -N -e "SELECT @@character_set_server, @@collation_server, @@innodb_buffer_pool_size/1024/1024/1024"
```
→ `utf8mb4  utf8mb4_unicode_ci  2.0`. The `appdb` test database is not affected.

## 6. The `frappe` user (runs Frappe; no sudo, no password)
```bash
adduser --disabled-password --gecos "" frappe
chmod 750 /home/frappe
```

## 7. bench (Frappe's tool), for the `frappe` user
```bash
su - frappe
pipx install frappe-bench
pipx ensurepath
exit
su - frappe -c 'bench --version'
```
→ a version number (5.x).

## 8. Final check
```bash
for c in git node yarn redis-server wkhtmltopdf; do printf "%-13s " $c; $c --version 2>&1 | head -1; done
su - frappe -c 'bench --version'
mariadb -N -e "SELECT @@collation_server"         # utf8mb4_unicode_ci
systemctl is-active mariadb nginx strongswan sentinel-isolation sentinel-ids
ss -ltnH | awk '{print $4}' | sort -u             # nothing new on 0.0.0.0 or the public address
```
Then tell Claude: phase 2 (bench init, ERPNext + your POS app, the site) is prepared next.

## Do NOT
- run `bench setup production`, `bench setup nginx` or `sudo bench ...`: they overwrite the PC's nginx (the tunnel
  listener) and install supervisor. The Frappe services are run by systemd units of our own (phase 2), so the
  lockdown can stop and lock them.
- open any port in ufw: nothing here needs it.
