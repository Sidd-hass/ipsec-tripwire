#!/bin/bash
# Laptop test of the new Detach flow on a Docker copy of the PC. Nothing here touches the real servers.
#   ./sim.sh up        build + start the test PC and the stand-in controller
#   ./sim.sh status    tunnels / lock / services / backend answer
#   ./sim.sh detach    press "Detach": same call the Telegram button makes to the REAL controller
#   ./sim.sh restore   tunnels back (dummy t3 config back, incident resolved, controller releases); DB stays locked
#   ./sim.sh unlock    unlock the database with the admin key (asks for it)
#   ./sim.sh telegram  what would have been sent to Telegram
#   ./sim.sh down      remove both containers (and the test data)
set -e
cd "$(dirname "$0")"
PC=sentinel-pc-sim CTRL=sentinel-ctrl-sim NET=sentinel-sim IMG=sentinel-pc-sim:22.04
SRC="$(cd ../../src && pwd)/sentinel" ST="$PWD/.state"
pc() { docker exec $PC bash -c "$*"; }
# call the real controller's API, as the Telegram relay (relay token) or the admin (admin token)
api() { local tok; tok=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1]))[sys.argv[2]])" "$ST/ctrl.json" "$1")
        docker exec $CTRL curl -s -m 30 -X POST -H "Authorization: Bearer $tok" -H "Content-Type: application/json" \
            -d "${3:-{\}}" "http://127.0.0.1:9000$2"; echo; }
state() { local tok; tok=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['admin_token'])" "$ST/ctrl.json")
          docker exec $CTRL curl -s -m 5 -H "Authorization: Bearer $tok" http://127.0.0.1:9000/api/state; }

case "${1:-status}" in
up)
    mkdir -p "$ST/ctrl" && chmod 700 "$ST"
    docker build -q -t $IMG . >/dev/null && echo "image built"
    docker network inspect $NET >/dev/null 2>&1 || docker network create $NET >/dev/null
    if [ ! -f "$ST/admin-key" ]; then          # a TEST admin key: only the hash goes into the PC
        python3 -c "import secrets;print(secrets.token_urlsafe(18))" > "$ST/admin-key"; chmod 600 "$ST/admin-key"
    fi
    python3 - "$ST" <<'PY'
import json, secrets, sys, os
sys.path.insert(0, os.path.abspath("../../src"))
os.environ["SENTINEL_CONFIG"] = "/dev/null"
from sentinel.lockdown import make_hash
st = sys.argv[1]; key = open(f"{st}/admin-key").read().strip()
secret = secrets.token_hex(32)
pc = {"node": "pc", "shared_secret": secret, "controller": {"host": "sentinel-ctrl-sim", "port": 9000},
      "ids": {"spool_file": "/var/lib/sentinel/alert-spool.jsonl"},
      "isolation_agent": {"role": "pc", "pull": True, "pull_every": 0.5, "state_file": "/var/lib/sentinel/isolation.json",
          "ipsec": [{"name": "t3", "conf": "/etc/swanctl/conf.d/t3.conf", "ike": "t3", "child": "t3-child",
                     "initiate": False, "cut": True}],
          "lockdown": {"services": ["mariadb", "pp-backend"], "reboot": True, "reboot_delay": 5,
                       "admin_key_hash": make_hash(key),
                       "checks": {"mariadb": "mariadb-admin ping --silent",
                                  "pp-backend": "curl -sf http://127.0.0.1:8000/api/health"}}}}
ctrl = {"node": "proxy", "shared_secret": secret,
        "admin_token": secrets.token_hex(24), "relay_token": secrets.token_hex(24),
        "controller": {"host": "0.0.0.0", "bind": "0.0.0.0", "port": 9000, "state_file": "/data/controller.json"},
        "notify": {"relay_url": "http://127.0.0.1:9300"},
        "isolation": {"targets": {}, "pull_targets": ["pc"], "required": ["pc"], "pull_wait_seconds": 3,
                      "deadline_seconds": 5},
        "policy": {"mode": "manual", "auto_ban": False, "heartbeat_nodes": [], "release_quiet_seconds": 5}}
for name, c in (("pc.json", pc), ("ctrl.json", ctrl)):
    with open(f"{st}/{name}", "w") as f: json.dump(c, f, indent=1)
    os.chmod(f"{st}/{name}", 0o600)
PY
    docker rm -f $PC $CTRL >/dev/null 2>&1 || true
    docker run -d --name $CTRL --network $NET -e SENTINEL_CONFIG=/etc/sentinel/sentinel.json -e PYTHONUNBUFFERED=1 \
        -e PYTHONPATH=/opt/sentinel -v "$SRC":/opt/sentinel/sentinel:ro -v "$ST/ctrl.json":/etc/sentinel/sentinel.json:ro \
        -v "$PWD/files/fake_relay.py":/opt/fake_relay.py:ro -v "$PWD/files/ctrl-entry.sh":/opt/ctrl-entry.sh:ro \
        -v "$ST/ctrl":/data --entrypoint bash $IMG /opt/ctrl-entry.sh >/dev/null
    # the PC's /etc/sentinel is a writable folder (not a read-only file): "lockdown set-key" rewrites the config
    mkdir -p "$ST/pcetc" && cp "$ST/pc.json" "$ST/pcetc/sentinel.json" && chmod 600 "$ST/pcetc/sentinel.json"
    docker run -d --name $PC --hostname pc-sim --network $NET --restart always \
        --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock \
        -v "$SRC":/opt/sentinel/sentinel:ro -v "$ST/pcetc":/etc/sentinel $IMG >/dev/null
    echo "waiting for MariaDB..."; for i in $(seq 40); do pc "mariadb-admin ping --silent" 2>/dev/null && break; sleep 1; done
    pc "mariadb < /opt/pp-backend/dbinit.sql && echo 'dummy t3 tunnel config' > /etc/swanctl/conf.d/t3.conf"
    sleep 2; "$0" status ;;
status)
    echo "controller:    $(state | python3 -c "import sys,json;d=json.load(sys.stdin);print('backend ISOLATED' if d['isolated'] else 'backend connected', '| db locked:', d.get('db_locked'), '| open incidents:', [i['id'] for i in d['incidents'] if i['status']=='open'])" 2>/dev/null || echo 'not answering')"
    echo "PC (re)started: $(docker inspect -f '{{.State.StartedAt}}' $PC | cut -c12-19) UTC, running: $(docker inspect -f '{{.State.Running}}' $PC)"
    echo "t3 config:     $(pc 'test -f /etc/swanctl/conf.d/t3.conf && echo present || echo DELETED' 2>/dev/null)"
    echo "isolated:      $(pc 'cat /var/lib/sentinel/isolation.json 2>/dev/null || echo "{}"')"
    echo "lock:          $(pc 'cd /opt/sentinel && SENTINEL_CONFIG=/etc/sentinel/sentinel.json python3 -m sentinel.lockdown status' 2>/dev/null | tr -d '\n ' | cut -c1-200)"
    echo "backend API:   $(pc 'curl -s -m 3 http://127.0.0.1:8000/api/items || echo "no answer (stopped)"' 2>/dev/null)" ;;
detach)  echo "Detach pressed (as the Telegram button): $(api relay_token /api/isolate '{"reason":"demo","by":"sim"}')" ;;
restore)
    pc "echo 'dummy t3 tunnel config' > /etc/swanctl/conf.d/t3.conf" && echo "t3 tunnel config put back (as restore_all.sh would)"
    for i in $(state | python3 -c "import sys,json;print(' '.join(i['id'] for i in json.load(sys.stdin)['incidents'] if i['status']=='open'))"); do
        echo "resolve $i: $(api admin_token /api/incidents/$i/resolve '{"note":"sim restore"}' | cut -c1-80)"; done
    echo "release: $(api admin_token /api/release '{"force":true}')" ;;
unlock)
    read -rsp "admin key: " K; echo
    printf '%s\n' "$K" | docker exec -i $PC bash -c 'cd /opt/sentinel && SENTINEL_CONFIG=/etc/sentinel/sentinel.json python3 -m sentinel.lockdown unlock' ;;
telegram) docker exec $CTRL cat /data/telegram.log 2>/dev/null || echo "(nothing yet)" ;;
down) docker rm -f $PC $CTRL >/dev/null 2>&1; docker network rm $NET >/dev/null 2>&1
      docker run --rm -v "$ST":/st $IMG rm -rf /st/pcetc /st/ctrl 2>/dev/null; rm -rf "$ST"; echo removed ;;
*) sed -n 2,10p "$0" ;;
esac
