#!/bin/bash
# READ-ONLY health check of the UAT servers, run from the laptop. Changes nothing on any server:
# no restart, no reboot, no delete, no config change. Prints no secrets (no tunnel keys, tokens or configs).
# Output: build/uat/check-<time>.txt (also shown on screen). SSH asks for each root password (3 times).
set -uo pipefail
cd "$(dirname "$0")/../.."
OUT=build/uat/check-$(date +%Y%m%d-%H%M%S).txt
MW=203.0.113.20 PX=198.51.100.30 PC=198.51.100.40

common='
echo "### $(hostname)   $(date -u +%FT%TZ)"
echo "--- services (active / enabled)"
for u in $UNITS; do printf "%-22s %-9s %s\n" "$u" "$(systemctl is-active $u 2>/dev/null)" "$(systemctl is-enabled $u 2>/dev/null)"; done
echo "--- tunnel configs (names only)"; ls /etc/swanctl/conf.d/ 2>/dev/null
echo "--- tunnels"; swanctl --list-sas 2>/dev/null | grep -E "ESTABLISHED|INSTALLED|CONNECTING" || echo "(none)"
echo "--- tunnel cards"; ip -br addr | grep ipsec
echo "--- listening TCP"; ss -tlnH | awk "{print \$4}" | sort -u | tr "\n" " "; echo
echo "--- suricata"
grep -nE "^\s+- interface: |^\s+HOME_NET:" /etc/suricata/suricata.yaml 2>/dev/null | head -2
ps -o rss=,etime= -C Suricata-Main 2>/dev/null | awk "{printf \"suricata RSS %d MB, running %s\n\", \$1/1024, \$2}"
ls -l --time-style=+%T /var/log/suricata/eve.json 2>/dev/null | awk "{print \"eve.json\", \$5, \"bytes, last write\", \$6}"
echo "alerts in eve.json: $(grep -c "\"event_type\":\"alert\"" /var/log/suricata/eve.json 2>/dev/null)"
grep "\"event_type\":\"alert\"" /var/log/suricata/eve.json 2>/dev/null | python3 -c "
import sys,json,collections
c=collections.Counter()
for l in sys.stdin:
    try: a=json.loads(l)[\"alert\"]; c[(a.get(\"severity\"),a.get(\"signature\",\"\")[:70])]+=1
    except Exception: pass
for (s,n),k in c.most_common(8): print(f\"  sev{s} x{k}  {n}\")"
echo "--- memory"; free -m | head -2
echo "--- sentinel logs"
for u in sentinel-ids sentinel-isolation; do echo "[$u]"; journalctl -u $u -n 6 --no-pager -o cat 2>/dev/null; done
echo "--- other servers public IPs found in files (names only)"
grep -rlE "$OTHERS" /etc /opt /var/lib/sentinel /root 2>/dev/null | grep -v "^/root/sentinel-uat/" || echo "(none)"
'

proxy_extra='
echo "--- controller state"
source /etc/sentinel/admin.env 2>/dev/null
curl -s -m 5 -H "Authorization: Bearer $SENTINEL_ADMIN_TOKEN" http://127.0.0.1:9000/api/state | python3 -c "
import sys,json; s=json.load(sys.stdin)
o=[i for i in s[\"incidents\"] if i[\"status\"]==\"open\"]
print(\"isolated:\", s[\"isolated\"], \" mode:\", s[\"mode\"], \" open incidents:\", len(o), \" total incidents:\", len(s[\"incidents\"]))
for e in s[\"events\"][-8:]: print(\"  \", e.get(\"msg\"), {k:v for k,v in e.items() if k in (\"sensor\",\"kind\",\"src\",\"level\",\"targets\")})"
unset SENTINEL_ADMIN_TOKEN
for u in sentinel-controller sentinel-telegram; do echo "[$u]"; journalctl -u $u -n 8 --no-pager -o cat 2>/dev/null; done
echo "Telegram Conflict lines in the last 30 min: $(journalctl -u sentinel-telegram --since -30min --no-pager 2>/dev/null | grep -c Conflict)"
echo "--- firewall"
echo "nftables boot service: $(systemctl is-enabled nftables 2>/dev/null)"
diff <(iptables-save 2>/dev/null | grep -E "^-A|^:" | sed "s/\[.*\]//") <(grep -E "^-A|^:" /etc/iptables/rules.v4 | sed "s/\[.*\]//") >/dev/null && echo "saved firewall = live firewall" || echo "saved firewall DIFFERS from live"
nft list table inet sentinel_iso >/dev/null 2>&1 && echo "kill-switch block table: PRESENT" || echo "kill-switch block table: absent"
'

check() {  # check <host> <label> <units> <other servers regex> [extra]
    echo; echo "================ $2 ($1)"
    ssh -o ConnectTimeout=10 root@"$1" "UNITS='$3' OTHERS='$4' bash -s" <<<"$common${5:-}" 2>&1
}

{
check "$MW" middleware "sentinel-xfrm strongswan nginx suricata sentinel-isolation sentinel-ids netfilter-persistent" '198\.51\.100\.30|198\.51\.100\.40'
check "$PX" proxy "sentinel-xfrm strongswan nginx suricata sentinel-controller sentinel-telegram sentinel-isolation sentinel-ids netfilter-persistent" '203\.0\.113\.20|198\.51\.100\.40' "$proxy_extra"
check "$PC" pc "sentinel-xfrm strongswan nginx suricata sentinel-isolation sentinel-ids ufw" '198\.51\.100\.30|203\.0\.113\.20'
echo; echo "================ from the laptop"
echo "API via the frontend: $(curl -s -m 10 http://203.0.113.10/api/method/ping)"
} | tee "$OUT"
echo; echo "saved to $OUT"
