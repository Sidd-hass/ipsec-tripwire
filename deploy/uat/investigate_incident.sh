#!/bin/bash
# READ-ONLY investigation of one Sentinel incident: collects what the attacker sent and whether anything is left
# behind on the middleware, plus the incident details from the controller on the proxy.
# Changes nothing on any server (no restart, no delete, no ban, no firewall change).
# Output: build/uat/incident-<id>-<time>.txt on the laptop. SSH asks for the proxy and middleware root passwords.
#
# Run: bash deploy/uat/investigate_incident.sh <incident-id> <attacker-ip> [since "YYYY-MM-DD HH:MM" UTC]
#  e.g. bash deploy/uat/investigate_incident.sh 355d632e 192.0.2.99 "2026-12-18 09:55"
set -euo pipefail
cd "$(dirname "$0")/../.."
ID=${1:?incident id}; IP=${2:?attacker ip}; SINCE=${3:-"$(date -u +%F) 00:00"}
[[ "$ID" =~ ^[0-9a-f]{8}$ ]] || { echo "bad incident id"; exit 1; }
[[ "$IP" =~ ^[0-9.]+$ ]] || { echo "bad ip"; exit 1; }
MW=203.0.113.20 PX=198.51.100.30
OUT=build/uat/incident-$ID-$(date -u +%Y%m%d-%H%M%S).txt
mkdir -p build/uat

run() { ssh -o ConnectTimeout=10 root@"$1" 'bash -s' <<<"$2" 2>&1; }

{
echo "# incident $ID  attacker $IP  since $SINCE UTC  collected $(date -u '+%F %T') UTC"

echo; echo "################ PROXY: incident details from the controller (read-only GET)"
run "$PX" "$(cat <<EOF
set +e
source /etc/sentinel/admin.env
curl -s -H "Authorization: Bearer \$SENTINEL_ADMIN_TOKEN" http://127.0.0.1:9000/api/state | python3 -c '
import sys, json, time
s = json.load(sys.stdin)
print("isolated:", s.get("isolated"), "mode:", s.get("mode"))
for i in s["incidents"]:
    if i["id"] == "$ID":
        print("status:", i["status"], "opened:", time.strftime("%F %T", time.gmtime(i["opened"])), "level:", i.get("level"))
        for a in i["alerts"]:
            print("ALERT", json.dumps({k: a.get(k) for k in ("ts","sensor","severity","kind","src","dst","detail")}, default=str)[:600])
        for src, p in i.get("attackers", {}).items():
            print("ATTACKER", src, "first:", p.get("first"), "detections:", len(p.get("detections", [])))
'
unset SENTINEL_ADMIN_TOKEN
echo "== proxy suricata lines for $IP"; grep -h '"$IP"' /var/log/suricata/eve.json* 2>/dev/null | wc -l
EOF
)"

echo; echo "################ MIDDLEWARE"
run "$MW" "$(cat <<EOF
set +e
IP=$IP; SINCE="$SINCE"
echo "== Suricata events for \$IP"
grep -h "\"\$IP\"" /var/log/suricata/eve.json* 2>/dev/null | python3 -c '
import sys, json
for l in sys.stdin:
    try: e = json.loads(l)
    except Exception: continue
    al, h = e.get("alert", {}), e.get("http", {})
    print(e.get("timestamp","")[:19], e.get("event_type"), e.get("src_ip"), "->", e.get("dest_ip"), e.get("dest_port"),
          "|", al.get("signature",""), al.get("signature_id",""), "|", h.get("http_method",""), str(h.get("url",""))[:160],
          h.get("status",""), "|", str(h.get("http_user_agent",""))[:80])' | tail -40
echo "== nginx requests from \$IP (time, method, url, status, bytes, user agent)"
{ cat /var/log/nginx/access.log /var/log/nginx/access.log.1 2>/dev/null; zcat /var/log/nginx/access.log.*.gz 2>/dev/null; } | grep "^\$IP " | cut -c1-300 | tail -40
echo "count: \$({ cat /var/log/nginx/access.log* 2>/dev/null; zcat /var/log/nginx/access.log.*.gz 2>/dev/null; } | grep -c "^\$IP ")"
echo "== status codes it got"
{ cat /var/log/nginx/access.log /var/log/nginx/access.log.1 2>/dev/null; } | grep "^\$IP " | awk '{print \$9}' | sort | uniq -c
echo "== nginx error log mentions"
grep -h "\$IP" /var/log/nginx/error.log* 2>/dev/null | cut -c1-250 | tail -10
echo "== open connections from \$IP now"
ss -tnp | grep -F "\$IP" || echo "none"
echo "== SSH from \$IP"
journalctl -u ssh --since "\$SINCE" --no-pager 2>/dev/null | grep -F "\$IP" | tail -10
last -i 2>/dev/null | grep -F "\$IP" || echo "no login from \$IP"
echo "== all successful SSH logins since \$SINCE"
journalctl -u ssh --since "\$SINCE" --no-pager -o short-iso 2>/dev/null | grep -E "Accepted" | sed -E 's/^([^ ]+) [^ ]+ [^:]+: /\\1 /' | cut -c1-200 | tail -20
echo "== fail2ban"
fail2ban-client banned 2>/dev/null
echo "== files changed since \$SINCE (system areas)"
find /etc /root /home /var/spool/cron /usr/local /opt /usr/bin /usr/sbin /bin /sbin /lib/systemd/system -xdev -type f -newermt "\$SINCE" 2>/dev/null | head -40
echo "== files in temp areas since \$SINCE"
find /tmp /var/tmp /dev/shm -xdev -type f -newermt "\$SINCE" 2>/dev/null | head -20
ls -la /tmp /var/tmp /dev/shm 2>/dev/null | grep -vE "^total|^d.* \.\.?$" | head -30
echo "== users with a shell, root keys, sudoers"
awk -F: '\$7 !~ /(nologin|false|sync)\$/ {print \$1, \$3, \$7}' /etc/passwd
ls -l --time-style=long-iso /root/.ssh/ 2>/dev/null; wc -l /root/.ssh/authorized_keys 2>/dev/null
ls -l --time-style=long-iso /etc/sudoers.d/ 2>/dev/null
echo "== cron"
for u in \$(cut -d: -f1 /etc/passwd); do c=\$(crontab -l -u \$u 2>/dev/null | grep -v '^#' | grep .); [ -n "\$c" ] && echo "[\$u] \$c"; done
ls -l --time-style=long-iso /etc/cron.d/ /etc/cron.hourly/ /etc/cron.daily/ 2>/dev/null | grep -v "^total"
echo "== systemd timers and enabled services changed recently"
systemctl list-timers --all --no-pager 2>/dev/null | head -20
find /etc/systemd/system -newermt "\$SINCE" 2>/dev/null
echo "== processes (newest 25) and anything running from temp dirs"
ps -eo user,pid,ppid,lstart,cmd --sort=-start_time | grep -vE "\[|ps -eo|grep|bash -s" | head -25
ls -l /proc/*/exe 2>/dev/null | grep -E "/tmp|/dev/shm|/var/tmp|deleted" | head
echo "== listening ports"
ss -tlnup
echo "== outbound connections (not tunnels/ssh)"
ss -tnp state established | grep -vE ":22 |:443 |172\.31\." | head -20
echo "== nginx worker user and processes"
ps -o user,pid,cmd -C nginx
EOF
)"
} > "$OUT"
echo "saved: $OUT"
