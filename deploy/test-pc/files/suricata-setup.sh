#!/bin/bash
# Suricata on the test-pc VM, set up like the real PC: af-packet on the main network card, HOME_NET = own address,
# Emerging Threats Open rules (suricata-update), alerts in /var/log/suricata/eve.json (read by sentinel-ids).
# Run on the VM as root, from the folder with the copied files:   bash suricata-setup.sh
set -euo pipefail
DEV=$(ip route show default | awk '{print $5}')
ADDR=$(ip -4 -o addr show "$DEV" | awk '{print $4}' | cut -d/ -f1)
Y=/etc/suricata/suricata.yaml
cp -n $Y $Y.orig                                           # keep the package's original once
sed -i -E "s|^(\s*)HOME_NET: \".*\"|\1HOME_NET: \"[$ADDR]\"|" $Y   # first (active) HOME_NET line
python3 - "$Y" "$DEV" <<'PY'
import re, sys
p, dev = sys.argv[1], sys.argv[2]
s = open(p).read()
# the first af-packet interface entry -> our card (the package default is eth0)
s = re.sub(r"(af-packet:\n(?:\s*#.*\n)*\s*- interface: )\S+", r"\g<1>" + dev, s, count=1)
open(p, "w").write(s)
PY
grep -m1 -E '^\s*HOME_NET:' $Y; grep -m1 -A0 -E '^\s*- interface: ' $Y
suricata-update -q || suricata-update                      # Emerging Threats Open rules -> /var/lib/suricata/rules/suricata.rules
suricata -T -c $Y -q && echo "suricata config test: OK"
systemctl enable suricata && systemctl restart suricata
