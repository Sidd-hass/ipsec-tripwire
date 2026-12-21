#!/bin/bash
# READ-ONLY look at the frontend server (and the middleware's current port-80 site) before phase 3.
# Changes nothing. Prints no secrets: env/config VALUES that look like passwords, keys or tokens are masked.
# Output: build/uat/frontend-<time>.txt. SSH asks for the root passwords (2 times).
set -uo pipefail
cd "$(dirname "$0")/../.."
OUT=build/uat/frontend-$(date +%Y%m%d-%H%M%S).txt
FE=203.0.113.10 MW=203.0.113.20
mask='s/((pass|secret|token|key|pwd|auth)[A-Za-z_]*["'"'"' ]*[:=] *["'"'"']?)[^ ;,"'"'"']+/\1<masked>/Ig'

fe='
echo "### $(hostname)  $(. /etc/os-release; echo $PRETTY_NAME)  kernel $(uname -r)"
echo "cpu $(nproc)  $(free -m | awk "/Mem/{print \"ram \"\$2\" MB, available \"\$7\" MB\"}")  disk $(df -h / | awk "NR==2{print \$4\" free\"}")"
echo "--- network"; ip -br addr; ip route | head -5
echo "--- listening"; ss -tulpnH | awk "{print \$1, \$5, \$7}" | sed "s/users:((\"\([^\"]*\)\".*/\1/" | sort -u
echo "--- firewall"; ufw status 2>/dev/null | head -15; iptables -S 2>/dev/null | head -20; nft list ruleset 2>/dev/null | head -5
echo "--- services (running, not systemd internals)"
systemctl list-units --type=service --state=running --no-legend | awk "{print \$1}" | grep -vE "^(systemd|dbus|getty|user@|polkit|serial|rsyslog|cron|ssh|snapd|multipathd|udisks|ModemManager|networkd|packagekit|unattended|irqbalance|qemu-guest|chrony|fwupd|upower|accounts|thermald)" | tr "\n" " "; echo
echo "--- web servers / apps"
nginx -v 2>&1; apache2 -v 2>/dev/null | head -1; node -v 2>/dev/null && echo "(node)"; pm2 ls 2>/dev/null | head -15
docker ps --format "{{.Names}} {{.Image}} {{.Ports}}" 2>/dev/null
echo "--- nginx config (secrets masked)"
for f in $(nginx -T 2>/dev/null | grep -oE "^# configuration file [^:]+" | awk "{print \$4}"); do
  case $f in */mime.types|*/fastcgi*|*/koi-*|*/win-*|*/scgi_params|*/uwsgi_params|*/snippets/*) continue;; esac
  echo "## $f"; grep -vE "^\s*(#|$)" "$f" | sed -E "$MASK"
done
echo "--- where the middleware is referenced (file: line, secrets masked)"
grep -rnE "203\.0\.113\.20|app-dev1|frappe" /etc/nginx /var/www /srv /opt /home /root 2>/dev/null --include="*.conf" --include="*.env" --include=".env*" --include="*.js" --include="*.json" --include="*.yml" --include="*.yaml" --include="*.py" -l 2>/dev/null | grep -v node_modules | head -20
grep -rnE "203\.0\.113\.20|app-dev1\.example\.com" /etc/nginx /var/www /srv /opt /home /root 2>/dev/null --include="*.conf" --include="*.env" --include=".env*" --include="*.json" --include="*.yml" --include="*.yaml" 2>/dev/null | grep -v node_modules | sed -E "$MASK" | cut -c1-220 | head -20
echo "--- HOW THE FRONTEND REACHES FRAPPE"
echo "[server-side config naming Frappe / the middleware / an API base URL] (file: line, secrets masked)"
grep -rnE "frappe\.cloud|203\.0\.113\.20|API_URL|BASE_URL|BACKEND|NEXT_PUBLIC_|VITE_|REACT_APP_" /etc/nginx /var/www /srv /opt /home /root \
  --include="*.conf" --include="*.env" --include=".env*" --include="*.json" --include="*.yml" --include="*.yaml" --include="*.toml" --include="*.config.js" --include="*.config.mjs" --include="*.config.ts" 2>/dev/null \
  | grep -vE "node_modules|/\.cache/|package-lock|yarn.lock" | sed -E "$MASK" | cut -c1-200 | head -30
echo "[built browser files that call Frappe or the middleware directly] (count per file)"
for d in /var/www /srv /opt /home /root; do
  grep -rlE "frappe\.cloud|203\.0\.113\.20" "$d" --include="*.js" --include="*.html" 2>/dev/null | grep -vE "node_modules|/\.cache/" | head -10 | while read f; do
    echo "  $f  frappe.cloud x$(grep -o "frappe\.cloud" "$f" | wc -l)  middleware-ip x$(grep -o "203\.0\.113\.20" "$f" | wc -l)"
    grep -oE "https?://[a-z0-9.-]*(frappe\.cloud|203\.0\.113\.20)[a-z0-9/:._-]*" "$f" | sort | uniq -c | head -5 | sed "s/^/      /"
  done
done
echo "[live connections from this server to Frappe / the middleware right now]"
ss -tnH state established 2>/dev/null | awk "{print \$4}" | grep -E ":(80|443)$" | sort | uniq -c | sort -rn | head -8
getent hosts app-dev1.example.com app-dev2.example.com
echo "[what the site answers locally]"
curl -s -o /dev/null -m 5 -w "GET / -> %{http_code} %{content_type}\n" http://127.0.0.1/ 2>/dev/null
curl -s -m 5 http://127.0.0.1/api/method/ping 2>/dev/null | head -c 200; echo
echo "--- ipsec / suricata present?"; command -v swanctl suricata 2>/dev/null; lsmod | grep -c xfrm
echo "--- recent SSH logins (who administers it)"; last -n 5 2>/dev/null | head -5
'

mw='
echo "### $(hostname): what the middleware serves on port 80 today"
nginx -T 2>/dev/null | grep -nE "^# configuration file|listen|server_name|location|proxy_pass|upstream" | head -30
echo "--- recent clients of port 80 (top source IPs, last 2000 requests; the frontend is 203.0.113.10)"
tail -n 2000 /var/log/nginx/access.log 2>/dev/null | awk "{print \$1}" | sort | uniq -c | sort -rn | head -8
'

{
echo "================ frontend ($FE)"
ssh -o ConnectTimeout=10 root@$FE 'bash -s' <<<"MASK=$(printf '%q' "$mask")
$fe" 2>&1
echo; echo "================ middleware ($MW)"
ssh -o ConnectTimeout=10 root@$MW 'bash -s' <<<"$mw" 2>&1
} | tee "$OUT"
echo; echo "saved to $OUT"
