#!/bin/bash
# Reconnect the UAT chain after a Detach, from the laptop, in the only safe order:
#   1. middleware: rewrite t2.conf (it only waits to be dialled)
#   2. proxy: resolve open incidents + release the kill switch, THEN rewrite t2.conf + t3.conf and dial t2
#      (restoring the proxy's files before the release would make the kill switch's watchdog see a live
#       tunnel while still "cut" and delete them again)
#   3. PC: rewrite t3.conf and dial the proxy. Last on purpose: strongSwan does not retry a dial the other
#      side refused, so the PC must only dial once the proxy has its t3 config back.
#   4. check: API answers through the chain
#
# Asks once for the T2 and T3 keys (hidden). The keys and the scripts travel over SSH stdin: nothing is
# written to the servers except the tunnel configs themselves, and no key appears in any command line.
# Logs in with the SSH key (aliases uat-middleware, uat-proxy, uat-pc in ~/.ssh/config). Run: bash deploy/uat/restore_all.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
R=build/uat/restore
MW=uat-middleware PX=uat-proxy PC=uat-pc   # ~/.ssh/config aliases (key login, no passwords)
[ -f "$R/proxy-tunnels.sh" ] || { echo "run: python3 deploy/uat/make_uat.py first"; exit 1; }

ask() {  # ask a key without echo, check it is 64 hex
    local k
    read -rsp "$1 key (64 hex, no 0x): " k; echo >&2
    [[ "$k" =~ ^[0-9a-fA-F]{64}$ ]] || { echo "that is not a 64-hex key" >&2; exit 1; }
    printf '%s' "$k"
}
T2=$(ask T2)
T3=$(ask T3)

run() {  # run <host> <script text>: the script (with the keys in it) goes over stdin, never to disk or argv
    ssh -o ConnectTimeout=10 -o BatchMode=yes "$1" 'bash -s' <<<"$2" || echo "($1 reported an error; continuing, step 4 checks the result)"
}

echo "== 1/4 middleware: t2"
run "$MW" "T2_KEY=$T2
$(cat "$R/middleware-tunnels.sh")"

echo "== 2/4 proxy: resolve + release, then t2 + t3"
run "$PX" "set -e
source /etc/sentinel/admin.env
A=\"Authorization: Bearer \$SENTINEL_ADMIN_TOKEN\"
for id in \$(curl -s -H \"\$A\" http://127.0.0.1:9000/api/state | python3 -c 'import sys,json;print(\" \".join(i[\"id\"] for i in json.load(sys.stdin)[\"incidents\"] if i[\"status\"]==\"open\"))'); do
  curl -s -o /dev/null -X POST -H \"\$A\" -d '{\"note\":\"restored with restore_all.sh\"}' http://127.0.0.1:9000/api/incidents/\$id/resolve && echo \"resolved incident \$id\"
done
curl -s -X POST -H \"\$A\" -d '{\"force\":true}' http://127.0.0.1:9000/api/release | python3 -c 'import sys,json;print(\"released:\", json.load(sys.stdin).get(\"released\"))'
unset SENTINEL_ADMIN_TOKEN A
set +e   # from here a slow tunnel dial must not abort the restore: step 4 is the real check
T2_KEY=$T2
T3_KEY=$T3
$(cat "$R/proxy-tunnels.sh")
swanctl --list-sas 2>/dev/null | grep ESTABLISHED || true"

echo "== 3/4 PC: t3 (dials the proxy)"
run "$PC" "T3_KEY=$T3
$(cat "$R/pc-tunnels.sh")"
unset T2 T3

echo "== 4/4 API through the chain"
for i in 1 2 3 4 5 6; do
    r=$(curl -s -m 10 http://203.0.113.10/api/method/ping || true)
    [[ "$r" == *pong* ]] && { echo "OK: $r"; exit 0; }
    sleep 5
done
echo "API not answering yet ($r). Check: swanctl --list-sas on the proxy and the PC."
exit 1
