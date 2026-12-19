#!/bin/bash
# READ-ONLY attack report: every alert the controller sent to Telegram, plus the raw evidence behind each one on
# the server that saw it (Suricata alert, what the attacker requested, what answer it got) and which ports each
# server exposes to the internet. Changes nothing anywhere.
# Output: build/uat/attacks-<time>.txt on the laptop. SSH asks for each server's root password (or uses the key).
#
# Run: bash deploy/uat/attack_report.sh ["since" e.g. "2026-12-18 00:00", UTC; default: yesterday 00:00]
set -uo pipefail
cd "$(dirname "$0")/../.."
SINCE=${1:-"$(date -u -d yesterday +%F) 00:00"}
declare -A HOST=([frontend]=203.0.113.10 [middleware]=203.0.113.20 [proxy]=198.51.100.30 [pc]=198.51.100.40)
OUT=build/uat/attacks-$(date -u +%Y%m%d-%H%M%S).txt
mkdir -p build/uat

run() {  # prefer the key alias, else password login
  if ssh -o BatchMode=yes -o ConnectTimeout=6 "uat-$1" true 2>/dev/null; then ssh "uat-$1" 'bash -s' <<<"$2" 2>&1
  else echo "(password for the $1)" >&2; ssh -o ConnectTimeout=10 root@"${HOST[$1]}" 'bash -s' <<<"$2" 2>&1; fi
}

per_server='
set +e
SINCE_EPOCH=$(date -u -d "$SINCE" +%s)
echo "== public listening ports (not loopback, not tunnel addresses)"
ss -tulnpH | awk "{print \$1, \$5, \$7}" | grep -vE "127\.0\.0|\[::1\]|172\.31\.|%lo" | sed "s/users:((\"\([^\"]*\)\".*/\1/" | sort -u
echo "== firewall INPUT policy and open ports"
iptables -S INPUT 2>/dev/null | grep -E "^-P|dport|dports" | head -15
command -v ufw >/dev/null && ufw status 2>/dev/null | head -12
echo "== Suricata alerts since $SINCE (severity 1-2), grouped"
python3 - "$SINCE_EPOCH" <<"PY"
import sys, json, glob, collections, datetime
since = float(sys.argv[1]); rows = []
for f in sorted(glob.glob("/var/log/suricata/eve.json*")):
    if f.endswith(".gz"): continue
    for l in open(f, errors="replace"):
        if "\"event_type\":\"alert\"" not in l: continue
        try: e = json.loads(l)
        except Exception: continue
        try: ts = datetime.datetime.strptime(e["timestamp"][:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc).timestamp()
        except Exception: continue
        a = e.get("alert", {})
        if ts < since or a.get("severity", 3) > 2: continue
        if a.get("category") in ("Generic Protocol Command Decode", "Not Suspicious Traffic", "Unknown Traffic"): continue
        h = e.get("http", {})
        rows.append((e["timestamp"][:19], e.get("src_ip"), e.get("dest_port"), a.get("severity"), a.get("signature", ""),
                     h.get("http_method", ""), str(h.get("url", ""))[:90], h.get("status", ""), str(h.get("http_user_agent", ""))[:40]))
print(f"total {len(rows)} alerts (severity 1 = high, 2 = medium)")
by = collections.Counter((r[4], r[3], r[2]) for r in rows)
for (sig, sev, port), n in by.most_common(15): print(f"  {n:4}x  sev{sev}  port {port}  {sig[:90]}")
print("-- high (severity 1) alerts in full:")
for r in [r for r in rows if r[3] == 1][-40:]: print("  ", " | ".join(str(x) for x in r))
print("-- top sources:")
for ip, n in collections.Counter(r[1] for r in rows).most_common(10): print(f"  {n:4}x  {ip}")
PY
echo "== nginx: requests from the alert sources and the answers they got"
IPS=$(python3 - "$SINCE_EPOCH" <<"PY"
import sys, json, glob, datetime
since = float(sys.argv[1]); s = set()
for f in glob.glob("/var/log/suricata/eve.json*"):
    if f.endswith(".gz"): continue
    for l in open(f, errors="replace"):
        if "\"event_type\":\"alert\"" not in l or "\"severity\":1" not in l: continue
        try: e = json.loads(l); ts = datetime.datetime.strptime(e["timestamp"][:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc).timestamp()
        except Exception: continue
        if ts >= since: s.add(e.get("src_ip"))
print(" ".join(sorted(x for x in s if x)))
PY
)
for ip in $IPS; do
  n=$(cat /var/log/nginx/access.log /var/log/nginx/access.log.1 2>/dev/null | grep -c "^$ip ")
  [ "$n" = 0 ] && continue
  echo "-- $ip: $n requests; status codes: $(cat /var/log/nginx/access.log /var/log/nginx/access.log.1 2>/dev/null | grep "^$ip " | awk "{print \$9}" | sort | uniq -c | tr "\n" " ")"
  cat /var/log/nginx/access.log /var/log/nginx/access.log.1 2>/dev/null | grep "^$ip " | awk "\$9 ~ /^2/" | cut -c1-220 | head -5 | sed "s/^/     200-ish: /"
done
echo "== requests that got 2xx on typical exploit paths (all clients)"
cat /var/log/nginx/access.log /var/log/nginx/access.log.1 2>/dev/null | grep -iE "\.env|\.git|wp-|phpunit|cgi-bin|GponForm|/shell|eval|\.\./|base64|/bin/sh|wget |curl |xdebug|actuator|boaform|setup\.cgi" | awk "\$9 ~ /^2/" | cut -c1-220 | tail -10
echo "== fail2ban"
fail2ban-client status 2>/dev/null | tail -1; fail2ban-client banned 2>/dev/null | head -c 600; echo
echo "== successful SSH logins since $SINCE"
journalctl -u ssh -u sshd --since "$SINCE" --no-pager -o short-iso 2>/dev/null | grep -E "Accepted" | sed -E "s/^([^ ]+) [^ ]+ [^:]+: /\1 /" | cut -c1-160 | tail -15
'

{
echo "# attack report since $SINCE UTC, collected $(date -u '+%F %T') UTC"
echo; echo "################ CONTROLLER (proxy): every alert sent to Telegram"
run proxy "$(cat <<EOF
source /etc/sentinel/admin.env
curl -s -H "Authorization: Bearer \$SENTINEL_ADMIN_TOKEN" http://127.0.0.1:9000/api/state | python3 -c '
import sys, json, time
s = json.load(sys.stdin)
print("isolated:", s.get("isolated"), "mode:", s.get("mode"))
for i in s["incidents"]:
    al = i.get("alerts", [])
    print("\nINCIDENT", i.get("id"), i.get("status"), "opened", time.strftime("%F %T", time.gmtime(i.get("opened", 0))), "level", i.get("level"), "note:", str(i.get("note", ""))[:80])
    for a in al:
        print("  ", time.strftime("%m-%d %H:%M:%S", time.gmtime(a.get("ts") or 0)), a.get("sensor"), a.get("severity"), a.get("kind"), a.get("src"), "|", str(a.get("detail",""))[:110])
print("\nEVENTS (last 60):")
for e in s.get("events", []): print("  ", time.strftime("%m-%d %H:%M:%S", time.gmtime(e["ts"])), e.get("msg"), {k: v for k, v in e.items() if k not in ("ts","msg")})
'
unset SENTINEL_ADMIN_TOKEN
EOF
)"
for n in frontend middleware proxy pc; do
  echo; echo "################ $n (${HOST[$n]})"
  run "$n" "SINCE='$SINCE'
$per_server"
done
} > "$OUT"
echo "saved: $OUT"
