#!/bin/bash
# Real PC: install the new Sentinel code (lockdown.py + host-watch fix) and add the lockdown block to the config.
# Run as root from the folder holding sentinel.tgz + lockdown.json. Does NOT touch the firewall or fail2ban.
# Do this only while the PC is NOT isolated: if it is, the agent locks MariaDB at once when it restarts.
set -euo pipefail
python3 -c "import json,sys; s=json.load(open('/var/lib/sentinel/isolation.json')); sys.exit(1 if s.get('isolated') else 0)" \
  || { echo "STOP: the PC is isolated (t3 cut). Restore t3 first."; exit 1; }
TS=$(date +%Y%m%d-%H%M%S)
cp -a /opt/sentinel "/root/opt-sentinel.before-lockdown-$TS"
cp -a /etc/sentinel/sentinel.json "/root/sentinel.json.before-lockdown-$TS"
tar -xzf sentinel.tgz -C /opt/sentinel            # replaces /opt/sentinel/sentinel/*.py
python3 - <<'PY'
import json, os
P = "/etc/sentinel/sentinel.json"
c = json.load(open(P))
new = json.load(open("lockdown.json")); new.pop("_comment", None)
old = c["isolation_agent"].get("lockdown", {})
if old.get("admin_key_hash"):
    new["admin_key_hash"] = old["admin_key_hash"]    # keep a key already set
c["isolation_agent"]["lockdown"] = new
tmp = P + ".tmp"
with open(tmp, "w") as f:
    json.dump(c, f, indent=1)
os.chmod(tmp, 0o600); os.replace(tmp, P)
print("lockdown block written for", new["services"], "| admin key set:", bool(new["admin_key_hash"]))
PY
python3 -m py_compile /opt/sentinel/sentinel/*.py
systemctl restart sentinel-isolation sentinel-ids
sleep 3
systemctl is-active sentinel-isolation sentinel-ids
journalctl -u sentinel-isolation -n 5 --no-pager -o cat
