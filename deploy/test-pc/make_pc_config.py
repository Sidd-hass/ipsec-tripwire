#!/usr/bin/env python3
"""Make the test-pc's Sentinel config: the REAL PC's config (build/uat/pc/sentinel.json: same shared secret,
controller 172.31.3.1:9000 through t3) + files/lockdown.json with YOUR admin key's hash (asked hidden).
Writes .state/pc-real.json (600). Run from ~/sentinel/deploy/test-pc:   python3 make_pc_config.py"""
import getpass, json, os
here = os.path.dirname(os.path.abspath(__file__))
c = json.load(open(os.path.join(here, "../../build/uat/pc/sentinel.json")))
lk = json.load(open(os.path.join(here, "files/lockdown.json")))
lk.pop("_comment", None)
h = getpass.getpass("admin key HASH (pbkdf2_sha256$...): ").strip()
assert h.startswith("pbkdf2_sha256$"), "paste the HASH (from: python3 -m sentinel.lockdown hash), not the key"
lk["admin_key_hash"] = h
c["isolation_agent"]["lockdown"] = lk
os.makedirs(os.path.join(here, ".state"), mode=0o700, exist_ok=True)
out = os.path.join(here, ".state/pc-real.json")
with open(out, "w") as f:
    json.dump(c, f, indent=1)
os.chmod(out, 0o600)
print("written", out)
