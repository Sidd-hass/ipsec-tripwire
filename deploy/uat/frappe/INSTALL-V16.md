# Frappe / ERPNext v16 on the real PC (Ubuntu 22.04)

Based on the forum guide "How to install ERPNext v16 on Ubuntu 24.04"
(discuss.frappe.io/t/159255), adapted to this PC and to the Sentinel chain.
Replaces steps 3 and 7 of PREPARE-PC.md (those were for v15: Node 20, pipx).

**State checked 2026-12-24 (read-only):** packages installed, Ubuntu redis-server disabled, Node 20 + Yarn 1.22,
wkhtmltopdf 0.12.6.1 (patched qt), 60-frappe.cnf active (utf8mb4, 2 GB buffer pool), MariaDB 10.6.23.
No `frappe` user, no bench yet. No hosting-panel installed (`/usr/local/mgr5` absent).

**Result (2026-12-25):** done, see [../CURRENT-STATE.md](../CURRENT-STATE.md). Site `app-erp` (not `erp.internal`),
apps pinned to dev2's versions, database restored from the dev1 backup, production run by **supervisor** (set up by
the user, see "What was done after H"), PC nginx → local Frappe, lock covers nginx + Frappe + MariaDB.

**Rules for every step**
- As root on the PC, one line at a time, and first in the shell: `export NEEDRESTART_MODE=l`
- PC connected, not isolated (`./sentinel status`). Telegram will report the changes: that is you.
- If nginx is down after an apt step: `nginx -t && systemctl start nginx`
- **No ufw change.** Everything new listens on 127.0.0.1; traffic comes only through t3 to nginx.

**Skipped from the forum guide, on purpose**
`usermod -aG sudo` (frappe gets no sudo) · `mysql_secure_installation` (done; and never allow remote root) ·
editing my.cnf (60-frappe.cnf does it) · `chmod -R o+rx /home/...` · the `ufw allow` line ·
`sudo bench setup production`, `bench setup nginx`, supervisor (they overwrite the tunnel nginx) ·
access on `http://server-ip:80` · `dns_multitenant`, `add-domain`, certbot.

---

## 0. Start again (only to undo A–D; keeps the prep: packages, wkhtmltopdf, 60-frappe.cnf, MariaDB, lockdown)
As root, one line at a time:
```bash
export NEEDRESTART_MODE=l
mariadb -e "DROP USER IF EXISTS 'frappe_admin'@'localhost';"
ps -u frappe                               # must list nothing; else: loginctl terminate-user frappe
deluser --remove-home frappe               # removes /home/frappe: uv, Python 3.14, bench, pip links
apt-get purge -y nodejs
rm -f /etc/apt/sources.list.d/nodesource.sources /usr/share/keyrings/nodesource.gpg
rm -rf /usr/lib/node_modules/yarn /usr/bin/yarn /usr/bin/yarnpkg
apt-get update
which node yarn; id frappe; mariadb -N -e "SELECT user FROM mysql.user"   # none / no such user / no frappe_admin
systemctl is-active nginx mariadb strongswan sentinel-isolation sentinel-ids
```

## A. Node 24 (v16 needs it; Node 20 is installed)
```bash
export NEEDRESTART_MODE=l
cd /tmp
curl -fsSL https://deb.nodesource.com/setup_24.x -o nodesource_setup_24.sh
less nodesource_setup_24.sh            # read it: it switches the NodeSource repo to 24.x
bash nodesource_setup_24.sh
apt-get install -y nodejs
npm install -g yarn
node -v; yarn -v                        # v24.x, 1.22.x
systemctl is-active nginx               # active
```

## B. The `frappe` user (no sudo, no password)
```bash
adduser --disabled-password --gecos "" frappe
chmod 750 /home/frappe
```

## C. uv + Python 3.14 + bench, only for the frappe user
The system Python 3.10 stays untouched.
```bash
su - frappe
curl -LsSf https://astral.sh/uv/install.sh -o /tmp/uv-install.sh
less /tmp/uv-install.sh                 # read it: installs uv into ~/.local/bin
sh /tmp/uv-install.sh
source ~/.profile                       # or log out/in, so ~/.local/bin is on PATH
uv python install 3.14
uv python find 3.14                     # note this path
uv tool install frappe-bench
bench --version
exit
```

## D. A MariaDB admin login for bench (root is socket-only, bench cannot use it)
bench asks for it only in `new-site` (and later restore/drop-site); the site's own DB login is created and
stored by bench. The password lives only on the laptop in `~/sentinel/build/uat/frappe-dbadmin.cnf` (600)
and goes to the PC through ssh, never typed or shown (typing it at a `read` prompt went wrong once:
pasted lines were taken as the password).

**On the laptop**, once (skip if the file exists):
```bash
umask 077
printf '[client]\nuser=frappe_admin\npassword=%s\nhost=localhost\n' "$(openssl rand -hex 16)" > ~/sentinel/build/uat/frappe-dbadmin.cnf
```
**On the laptop**, create the login on the PC from the file, or set its password again if it exists
(safe to rerun; prints `done` only if MariaDB accepted it; on an SQL error the client echoes the statement,
password included, hence `IF NOT EXISTS` so it does not fail):
```bash
grep '^password=' ~/sentinel/build/uat/frappe-dbadmin.cnf | cut -d= -f2 | ssh pc 'read -r P; mariadb <<EOF && echo done
CREATE USER IF NOT EXISTS '"'"'frappe_admin'"'"'@'"'"'localhost'"'"';
ALTER USER '"'"'frappe_admin'"'"'@'"'"'localhost'"'"' IDENTIFIED BY '"'"'$P'"'"';
GRANT ALL PRIVILEGES ON *.* TO '"'"'frappe_admin'"'"'@'"'"'localhost'"'"' WITH GRANT OPTION;
EOF
unset P'
```
**Test** (laptop): `ssh pc 'mariadb --defaults-extra-file=/dev/stdin -e "SELECT CURRENT_USER()"' < ~/sentinel/build/uat/frappe-dbadmin.cnf`
→ `frappe_admin@localhost`.

**Also needed: `frappe_admin@127.0.0.1`.** MariaDB runs with `skip-name-resolve`, so `localhost` (socket) and
`127.0.0.1` (TCP) are different accounts, and bench connects by TCP. Without it `new-site` fails with
*Host '127.0.0.1' is not allowed*. Same method as above, with `'frappe_admin'@'127.0.0.1'` (done 2026-12-24).

## E. bench init (Frappe v16)
```bash
su - frappe
cd ~
bench init --frappe-branch version-16 --python "$(uv python find 3.14)" frappe-bench
cd frappe-bench
```
Takes several minutes. If it fails, copy the last 30 lines to Claude; nothing outside /home/frappe is changed.

## F. Apps
```bash
bench get-app --branch version-16 erpnext
# bench get-app --branch version-16 hrms          # only if wanted
# bench get-app <your POS app git URL> --branch <branch>
```
**As done (2026-12-24):** erpnext, hrms, india_compliance (resilient-tech/india-compliance), builder,
email_delivery_service, app_erp (example-org/app_erp, version-16), india_payroll (frappe/india-payroll, the **hyphen** repo;
frappe/india_payroll is an old unrelated app). Then **pinned to dev2's exact versions**, in each app:
```bash
cd ~/frappe-bench/apps/<app> && git fetch --depth 1 upstream tag vX.Y.Z && git checkout vX.Y.Z
cd ~/frappe-bench && bench setup requirements && bench build      # one bench command at a time (bench_build.lock)
```
frappe v16.61.0, erpnext v16.61.0, hrms v16.60.1, india_compliance v16.11.2, builder v1.40.1, india_payroll v16.2.0.
The apps sit on detached tags: `bench update` would move them to the newest version-16.

## G. The site
Site name `erp.internal`: an internal name; in phase 3 nginx sends it as the Host header.
```bash
bench new-site erp.internal --db-root-username frappe_admin
#   asks: the frappe_admin password (step D), then a new Administrator password (the ERP login)
bench --site erp.internal install-app erpnext
bench --site erp.internal list-apps
bench use erp.internal
```
If `new-site` warns about the MariaDB version, stop and tell Claude (10.6 vs the guide's 11.8). (It does not:
v16 only warns below 10.6 or above 11.8.)

**As done:** test site `erp.internal` created, then dropped (`bench drop-site <site> --db-root-username frappe_admin
--no-backup`, then delete `archived/sites/<site>`). Real site **`app-erp`**, apps installed, then the dev1 backup
restored into it (`bench --site app-erp restore <file>.sql.gz`); india_payroll installed on it afterwards.

## H. Check (still no services, nothing exposed)
```bash
bench version --format table
bench --site erp.internal execute frappe.ping      # pong
exit
ss -ltnH | awk '{print $4}' | sort -u              # nothing new on 0.0.0.0 or the public address
```
Do **not** run `bench start` / `bench serve` (they listen on all addresses).

## What was done after H (2026-12-24/25)
- **Production by the user, with supervisor** (not systemd units): `apt-get install supervisor`, bench's
  `config/supervisor.conf` linked into `/etc/supervisor/conf.d/`, and bench's nginx file edited to listen on
  **127.0.0.1:80 only**. Copies: `nginx/frappe-bench.conf`, `supervisor/frappe-bench.conf`.
- PC `backend.conf` (t3) → local Frappe with Host `app-erp` (copy: `../nginx/pc-backend.conf`).
- Temporary public listener on the PC's IP (`nginx/public-temp.conf`, ufw rule) on the user's request.
- Lock: nginx + supervisor + MariaDB + process guard, Detach-tested (`../pc-lockdown/README.md`).
- Open security items: [../CURRENT-STATE.md](../CURRENT-STATE.md#open-items-security-discussion).

---

## TEMPORARY: frappe has passwordless sudo (since 2026-12-24) — REVOKE AFTER THE SETUP
Granted on the user's request so the setup runs without interruptions.

| | |
|---|---|
| File | `/etc/sudoers.d/90-frappe-temp` (440 root, checked with `visudo`) |
| Content | `frappe ALL=(ALL) NOPASSWD:ALL` |
| frappe's password | **none** (account locked for password login, `passwd -S frappe` → `L`): keep it that way. SSH on the PC accepts passwords from the internet and bots try all day (fail2ban: 639 failed logins); a password on frappe + sudo = root over SSH |
| How to use | as root `su - frappe`, then `sudo <command>`: no password asked |
| **Revoke (as root)** | `rm /etc/sudoers.d/90-frappe-temp`, then check `su - frappe -c 'sudo -n true'` → "a password is required" |

Even with sudo: never `sudo bench setup production`, `bench setup nginx`, supervisor, or ufw.
