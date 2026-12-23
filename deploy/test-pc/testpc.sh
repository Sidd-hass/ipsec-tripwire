#!/bin/bash
# Real-reboot test of the new Detach flow on a KVM VM ("test-pc"). Nothing here touches the UAT servers.
# The REAL controller runs on this laptop (Docker, port 192.168.122.1:9000, Telegram replaced by a log); the VM's
# Sentinel agent asks it "should I cut?" like the real PC asks the proxy.
#   ./testpc.sh setup      install backend + MariaDB test data + Sentinel (lockdown) on the VM, start the controller
#   ./testpc.sh status     controller / tunnel config / lock / services / backend answer
#   ./testpc.sh detach     press "Detach" (same call as the Telegram button)
#   ./testpc.sh restore    tunnel config back + incident resolved + release   (database stays LOCKED)
#   ./testpc.sh unlock     unlock the database with the admin key (asks for it, hidden)
#   ./testpc.sh telegram   what would have been sent to Telegram
#   ./testpc.sh ssh [cmd]  shell / command on the VM
#   ./testpc.sh stop       stop the laptop controller (the VM keeps running)
set -e
cd "$(dirname "$0")"
ST="$PWD/.state" SIM="$(cd ../pc-sim && pwd)" SRC="$(cd ../../src && pwd)/sentinel"
CTRL=testpc-ctrl IMG=sentinel-pc-sim:22.04 HOSTIP=192.168.122.1
IP=$(cat "$ST/ip")
vm() { ssh -i ~/.ssh/sentinel_ed25519 -o UserKnownHostsFile="$ST/known_hosts" -o StrictHostKeyChecking=accept-new \
           -o ConnectTimeout=5 -o BatchMode=yes sentinel-admin@$IP "$@"; }
api() { local tok; tok=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1]))[sys.argv[2]])" "$ST/ctrl.json" "$1")
        docker exec $CTRL curl -s -m 30 -X POST -H "Authorization: Bearer $tok" -H "Content-Type: application/json" \
            -d "${3:-{\}}" "http://127.0.0.1:9000$2"; echo; }
state() { local tok; tok=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['admin_token'])" "$ST/ctrl.json")
          docker exec $CTRL curl -s -m 5 -H "Authorization: Bearer $tok" http://127.0.0.1:9000/api/state; }
lockst() { vm 'cd /opt/sentinel && sudo SENTINEL_CONFIG=/etc/sentinel/sentinel.json python3 -m sentinel.lockdown status' 2>/dev/null | tr -d '\n ' | cut -c1-200; }

case "${1:-status}" in
setup)
    [ -f "$ST/admin-key" ] || { python3 -c "import secrets;print(secrets.token_urlsafe(18))" > "$ST/admin-key"; chmod 600 "$ST/admin-key"; }
    python3 - "$ST" "$HOSTIP" <<'PY'
import json, secrets, sys, os
sys.path.insert(0, os.path.abspath("../../src")); os.environ["SENTINEL_CONFIG"] = "/dev/null"
from sentinel.lockdown import make_hash
st, host = sys.argv[1], sys.argv[2]
key = open(f"{st}/admin-key").read().strip()
old = json.load(open(f"{st}/ctrl.json")) if os.path.exists(f"{st}/ctrl.json") else {}
secret = old.get("shared_secret") or secrets.token_hex(32)
pc = {"node": "pc", "shared_secret": secret, "controller": {"host": host, "port": 9000},
      "ids": {"spool_file": "/var/lib/sentinel/alert-spool.jsonl"},
      "isolation_agent": {"role": "pc", "pull": True, "pull_every": 0.5, "state_file": "/var/lib/sentinel/isolation.json",
          "ipsec": [{"name": "t3", "conf": "/etc/swanctl/conf.d/t3.conf", "ike": "t3", "child": "t3-child",
                     "initiate": False, "cut": True}],
          "lockdown": {"services": ["mariadb", "pp-backend"], "reboot": True, "reboot_delay": 5,
                       "admin_key_hash": make_hash(key),
                       "checks": {"mariadb": "mariadb-admin ping --silent",
                                  "pp-backend": "curl -sf http://127.0.0.1:8000/api/health"}}}}
ctrl = {"node": "proxy", "shared_secret": secret,
        "admin_token": old.get("admin_token") or secrets.token_hex(24), "relay_token": old.get("relay_token") or secrets.token_hex(24),
        "controller": {"host": "0.0.0.0", "bind": "0.0.0.0", "port": 9000, "state_file": "/data/controller.json"},
        "notify": {"relay_url": "http://127.0.0.1:9300"},
        "isolation": {"targets": {}, "pull_targets": ["pc"], "required": ["pc"], "pull_wait_seconds": 3, "deadline_seconds": 5},
        "policy": {"mode": "manual", "auto_ban": False, "heartbeat_nodes": [], "release_quiet_seconds": 5}}
for n, c in (("pc.json", pc), ("ctrl.json", ctrl)):
    with open(f"{st}/{n}", "w") as f: json.dump(c, f, indent=1)
    os.chmod(f"{st}/{n}", 0o600)
PY
    # laptop: the real controller + Telegram stand-in
    mkdir -p "$ST/ctrl"; docker rm -f $CTRL >/dev/null 2>&1 || true
    docker image inspect $IMG >/dev/null 2>&1 || docker build -q -t $IMG "$SIM" >/dev/null
    docker run -d --name $CTRL -p $HOSTIP:9000:9000 -e SENTINEL_CONFIG=/etc/sentinel/sentinel.json -e PYTHONUNBUFFERED=1 \
        -e PYTHONPATH=/opt/sentinel -v "$SRC":/opt/sentinel/sentinel:ro -v "$ST/ctrl.json":/etc/sentinel/sentinel.json:ro \
        -v "$SIM/files/fake_relay.py":/opt/fake_relay.py:ro -v "$SIM/files/ctrl-entry.sh":/opt/ctrl-entry.sh:ro \
        -v "$ST/ctrl":/data --entrypoint bash $IMG /opt/ctrl-entry.sh >/dev/null
    echo "controller running on $HOSTIP:9000"
    # VM: test backend, Sentinel code + config, units
    tar -C "$SRC/.." --exclude=__pycache__ -cz sentinel | vm 'sudo mkdir -p /opt/sentinel && sudo rm -rf /opt/sentinel/sentinel && sudo tar -C /opt/sentinel -xz'
    for f in pp-backend.py dbinit.sql pp-backend.service sentinel-isolation.service; do scp -q -i ~/.ssh/sentinel_ed25519 \
        -o UserKnownHostsFile="$ST/known_hosts" "$SIM/files/$f" sentinel-admin@$IP:/tmp/$f; done
    scp -q -i ~/.ssh/sentinel_ed25519 -o UserKnownHostsFile="$ST/known_hosts" "$ST/pc.json" sentinel-admin@$IP:/tmp/sentinel.json
    vm 'set -e; sudo install -d -m 700 /etc/sentinel /var/lib/sentinel; sudo install -m 600 /tmp/sentinel.json /etc/sentinel/sentinel.json
        sudo install -D -m 644 /tmp/pp-backend.py /opt/pp-backend/app.py
        sudo install -m 644 /tmp/pp-backend.service /tmp/sentinel-isolation.service /etc/systemd/system/
        sudo mariadb < /tmp/dbinit.sql; sudo mkdir -p /etc/swanctl/conf.d
        [ -f /var/lib/sentinel/isolation.json ] || echo "dummy t3 tunnel config (test)" | sudo tee /etc/swanctl/conf.d/t3.conf >/dev/null
        rm -f /tmp/sentinel.json /tmp/pp-backend.py /tmp/dbinit.sql /tmp/*.service
        sudo systemctl daemon-reload; sudo systemctl enable --now pp-backend >/dev/null 2>&1; sudo systemctl enable sentinel-isolation >/dev/null 2>&1
        sudo systemctl restart sentinel-isolation'
    sleep 3; "$0" status ;;
status)
    echo "controller:   $(state | python3 -c "import sys,json;d=json.load(sys.stdin);print('backend ISOLATED' if d['isolated'] else 'backend connected', '| db locked:', d.get('db_locked'), '| open incidents:', [i['id'] for i in d['incidents'] if i['status']=='open'])" 2>/dev/null || echo 'not running')"
    echo "VM:           $(vm 'echo up since $(uptime -s)' 2>/dev/null || echo 'DOWN (rebooting?)')"
    echo "t3 config:    $(vm 'test -f /etc/swanctl/conf.d/t3.conf && echo present || echo DELETED' 2>/dev/null)"
    echo "isolated:     $(vm 'sudo cat /var/lib/sentinel/isolation.json 2>/dev/null || echo "{}"' 2>/dev/null)"
    echo "lock:         $(lockst)"
    echo "backend API:  $(vm 'curl -s -m 3 http://127.0.0.1:8000/api/items || echo "no answer (stopped)"' 2>/dev/null)" ;;
detach) echo "Detach pressed (as the Telegram button): $(api relay_token /api/isolate '{"reason":"vm test","by":"test"}')" ;;
restore)
    vm 'echo "dummy t3 tunnel config (test)" | sudo tee /etc/swanctl/conf.d/t3.conf >/dev/null' && echo "t3 tunnel config put back (as restore_all.sh would)"
    for i in $(state | python3 -c "import sys,json;print(' '.join(i['id'] for i in json.load(sys.stdin)['incidents'] if i['status']=='open'))"); do
        echo "resolve $i: $(api admin_token /api/incidents/$i/resolve '{"note":"vm test restore"}' | cut -c1-60)"; done
    echo "release: $(api admin_token /api/release '{"force":true}')" ;;
unlock)
    if [ -t 0 ]; then read -rsp "admin key: " K; echo; else read -r K; fi
    printf '%s\n' "$K" | vm 'cd /opt/sentinel && sudo SENTINEL_CONFIG=/etc/sentinel/sentinel.json python3 -m sentinel.lockdown unlock 2>/dev/null' ;;
telegram) docker exec $CTRL cat /data/telegram.log 2>/dev/null || echo "(nothing yet)" ;;
ssh) shift; vm "$@" ;;
stop) docker rm -f $CTRL >/dev/null 2>&1; echo "controller stopped" ;;
*) sed -n 2,13p "$0" ;;
esac
