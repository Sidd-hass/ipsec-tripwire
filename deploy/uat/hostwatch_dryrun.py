# Dry run of the host-watch checks on a server BEFORE switching over: prints what would alert, sends nothing.
# Needs the new code in /root/sentinel-new and its config in /root/sentinel-new.json. Run: python3 /root/hostwatch_dryrun.py
import os, sys, json
# /root/sentinel-new holds the package files directly; expose it as the package "sentinel" via a link
os.makedirs("/root/hw-dry", exist_ok=True)
if not os.path.islink("/root/hw-dry/sentinel"):
    os.symlink("/root/sentinel-new", "/root/hw-dry/sentinel")
sys.path.insert(0, "/root/hw-dry")
os.environ["SENTINEL_CONFIG"] = "/root/sentinel-new.json"
from sentinel import hostwatch as hw
got = []
hw.emit = lambda kind, sev, src, detail, key=None: got.append(f"{kind} {sev}: {detail[:170]}")
t = hw.tcp_inodes()
pids = [int(d) for d in os.listdir("/proc") if d.isdigit()]
for p in pids: hw.check_process(p, t)
drops = hw.dropped()
print(f"processes={len(pids)} alerts={len(got)} temp-executables={len(drops)} public-card={__import__('sentinel.ids_agent', fromlist=['x']).default_iface()}")
for g in got: print("  ALERT", g)
for p, elf in list(drops.items())[:10]: print("  TEMP-EXEC", p, "(ELF)" if elf else "")
n = 0
import subprocess
src = open("/var/log/auth.log", errors="replace") if os.path.exists("/var/log/auth.log") else \
    subprocess.run(["journalctl", "--since", "-7d", "-o", "short-iso", "--no-pager", "-t", "sshd", "-t", "sshd-session"],
                   capture_output=True, text=True).stdout.splitlines()
print("login source:", "/var/log/auth.log" if os.path.exists("/var/log/auth.log") else "systemd journal")
for line in src:
    m = hw.ACCEPTED.search(line)
    if m: n += 1; last = m.groups()
print("auth.log Accepted lines:", n, "| last parsed: method=%s user=%s key=%s" % (last[0], last[1], (last[4] or "-")[:20]) if n else "")
keys = set(json.load(open("/root/sentinel-new.json"))["ids"]["hostwatch"]["admin_keys"])
print("last login uses the admin key:", bool(n and last[4] in keys))
print("web-user processes:", sorted({hw.pinfo(p)["comm"] for p in pids if hw.pinfo(p) and hw.pinfo(p)["user"] in ("www-data","nginx")}))
