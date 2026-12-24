#!/bin/bash
# Real PC: install MariaDB, local only (127.0.0.1 + unix socket), no firewall change. Run as root.
# No app database or user is created here: that comes with the app.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q mariadb-server
# listen on localhost only (Ubuntu's default; made explicit so an upgrade can't change it)
cat > /etc/mysql/mariadb.conf.d/99-sentinel-local.cnf <<'CNF'
# Sentinel: the database is reachable only from this server
[mysqld]
bind-address = 127.0.0.1
skip-name-resolve
CNF
systemctl enable mariadb
systemctl restart mariadb
# what mysql_secure_installation does: no anonymous users, no remote root, no test database
mariadb <<'SQL'
DELETE FROM mysql.global_priv WHERE User='';
DELETE FROM mysql.global_priv WHERE User='root' AND Host NOT IN ('localhost','127.0.0.1','::1');
DROP DATABASE IF EXISTS test;
DELETE FROM mysql.db WHERE Db='test' OR Db='test\\_%';
FLUSH PRIVILEGES;
SQL
mariadb-admin ping
ss -ltnp | grep -E ':3306\b' || true
