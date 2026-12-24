#!/bin/bash
# Read-only snapshot of a server's RUNTIME state: what lives only in memory and can be lost or rebuilt differently
# at a reboot (firewall rules and ban sets, routes, tunnel interfaces, kernel settings, running programs, /tmp ...).
# Run as root BEFORE a reboot, and again AFTER it, then compare:  diff -r <before> <after>
# Changes nothing. Writes /root/runtime-<label>-<time>/ and a .tgz of it.
# No secrets: no swanctl confs, no sentinel.json, no IPsec keys (xfrm state is listed without its key lines).
set -uo pipefail
LABEL=${1:-snapshot}
D=/root/runtime-$LABEL-$(date -u +%Y%m%d-%H%M%S)
umask 077; mkdir -p "$D"; cd "$D" || exit 1
x(){ local f=$1; shift; { echo "# $*"; "$@"; } > "$f" 2>&1; }

# --- firewall (the PC's ufw + fail2ban + sentinel-ids bans are all in the kernel's nftables at runtime)
x nft-ruleset.nft         nft list ruleset
x iptables-nft.rules      iptables-save
x ip6tables-nft.rules     ip6tables-save
x iptables-legacy.rules   iptables-legacy-save
x ufw-status.txt          ufw status verbose
x ufw-numbered.txt        ufw status numbered
{ for j in $(fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:\s*//p' | tr ',' ' '); do
    echo "== $j"; fail2ban-client status "$j"; done; } > fail2ban-bans.txt 2>&1

# --- network
x ip-addr.txt             ip -d addr
x ip-link.txt             ip -d link
x ip-route-all.txt        ip route show table all
x ip-rule.txt             ip rule
x ip6-route-all.txt       ip -6 route show table all
x tc-qdisc.txt            tc qdisc
x listening.txt           ss -tulpnH
x resolv.txt              cat /etc/resolv.conf
x resolvectl.txt          resolvectl status
ip xfrm state  2>&1 | grep -vE '^\s*(auth|enc|aead|comp)' > xfrm-state-nokeys.txt
x xfrm-policy.txt         ip xfrm policy
x swanctl-conns.txt       swanctl --list-conns
x swanctl-sas.txt         swanctl --list-sas

# --- kernel
x uname.txt               uname -a
x sysctl-all.txt          sysctl -a
x modules.txt             lsmod
x cmdline.txt             cat /proc/cmdline
x mounts.txt              findmnt -rn
x hostname.txt            bash -c 'hostname; hostnamectl'
x time.txt                timedatectl

# --- services and programs
x units-running.txt       systemctl list-units --type=service --state=running --no-legend --plain
x units-failed.txt        systemctl list-units --failed --no-legend --plain
x units-enabled.txt       systemctl list-unit-files --state=enabled --no-legend
x timers.txt              systemctl list-timers --all --no-legend
x tuned.txt               tuned-adm active
x processes.txt           ps -eo pid,user,etime,unit,args --sort=pid
# programs started BY HAND in a login session (not by systemd): these do NOT come back after a reboot
ps -eo pid,user,etime,unit,args | awk 'NR==1 || $4 ~ /^session-.*\.scope$/' > processes-by-hand.txt
x crontabs.txt            bash -c 'for u in $(cut -d: -f1 /etc/passwd); do c=$(crontab -l -u $u 2>/dev/null) && echo "== $u" && echo "$c"; done; ls -l /etc/cron.d'
x who.txt                 who

# --- MariaDB + Sentinel state (no secrets)
x mariadb.txt             bash -c 'mariadb-admin status; mariadb -N -e "SHOW DATABASES; SELECT CONCAT(User,\"@\",Host) FROM mysql.user; SELECT COUNT(*) FROM appdb.db_check"'
x sentinel-state.txt      bash -c 'ls -l /var/lib/sentinel/; cat /var/lib/sentinel/isolation.json; echo; cat /var/lib/sentinel/db-lock.json 2>/dev/null; ls -l /var/lib/sentinel/db-locked 2>&1'

# --- files wiped at boot (/tmp is cleaned at boot on Ubuntu 22.04, /run and /dev/shm are in memory)
x tmp-files.txt           find /tmp /var/tmp /dev/shm -xdev -mindepth 1 -maxdepth 3 -printf '%TY-%Tm-%Td %TH:%TM %10s %u %p\n'
TMPSZ=$(du -sk /tmp 2>/dev/null | cut -f1)
if [ "${TMPSZ:-0}" -lt 51200 ]; then
  tar -czf tmp-contents.tgz --exclude='/tmp/systemd-private-*' --exclude='/tmp/.X11-unix' /tmp 2>/dev/null
else echo "/tmp is ${TMPSZ} KB: not archived" > tmp-contents.SKIPPED; fi

cd /root && tar -czf "$D.tgz" "$(basename "$D")"
echo "$D"; echo "$D.tgz"; ls "$D" | wc -l
