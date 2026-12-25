"""Offline test of the lockdown process guard and the app + nginx lock order (no systemd, no real signals).
Run: python3 tests/test_lockdown_guard.py"""
import os, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from sentinel import common, lockdown as ld

d = tempfile.mkdtemp()
common._cfg = {"isolation_agent": {"lockdown": {
    "services": ["mariadb", "supervisor", "nginx"],
    "guard_users": ["frappe", "mysql"], "guard_grace": 0, "reboot": True, "stop_timeout": 1,
    "lock_file": os.path.join(d, "db-lock.json"), "flag_file": os.path.join(d, "db-locked")}}}
fails = 0


def check(name, cond):
    global fails
    print(("PASS " if cond else "FAIL ") + name)
    fails += 0 if cond else 1


# ---- fake process table + fake pgrep / kill ----
PROCS = {}            # pid -> user
SURVIVES_TERM = set() # pids that ignore SIGTERM
SIGNALS = []          # (pid, sig)


class R:
    def __init__(self, out): self.stdout, self.returncode = out, 0 if out else 1


def fake_run(cmd, **k):
    assert cmd[:2] == ["pgrep", "-u"], cmd
    return R("\n".join(str(p) for p, u in sorted(PROCS.items()) if u == cmd[2]))


def fake_kill(pid, sig):
    if pid not in PROCS:
        raise ProcessLookupError
    SIGNALS.append((pid, sig))
    if sig == 9 or pid not in SURVIVES_TERM:
        del PROCS[pid]


ld.subprocess.run = fake_run
ld.os.kill = fake_kill
ld.time.sleep = lambda s: None
TOLD = []
ld.tell = lambda kind, **k: TOLD.append((kind, k))
UNITS = {"mariadb": ["active", "enabled"], "supervisor": ["active", "enabled"], "nginx": ["active", "enabled"]}
CALLS = []


def fake_sh(cmd, timeout=30):
    CALLS.append(cmd)
    if cmd[:3] == ["systemctl", "disable", "--now"]:
        UNITS[cmd[3]] = ["inactive", "disabled"]
    return True, ""


ld.sh = fake_sh
ld.unit_state = lambda s: tuple(UNITS[s])
ld.write_lock_rules = lambda services: open(ld.flag_file(), "w").write("x")
ld.rules_in_place = lambda s: os.path.exists(ld.flag_file())

# 1. stray_pids reads every guarded user, ignores others
PROCS.update({101: "frappe", 102: "frappe", 201: "mysql", 301: "root"})
check("stray_pids lists frappe + mysql only", sorted(ld.stray_pids()) == [("frappe", 101), ("frappe", 102), ("mysql", 201)])

# 2. kill_strays: SIGTERM first, SIGKILL only for the ones that ignore it, root untouched
SURVIVES_TERM.add(102)
got = ld.kill_strays()
check("kill_strays counts per user", got == {"frappe": 2, "mysql": 1})
check("all got SIGTERM", {(101, 15), (102, 15), (201, 15)} <= set(SIGNALS))
check("only the survivor got SIGKILL", [s for s in SIGNALS if s[1] == 9] == [(102, 9)])
check("root process untouched", 301 in PROCS and all(p != 301 for p, _ in SIGNALS))

# 3. dry run: nothing signalled
SIGNALS.clear(); PROCS[103] = "frappe"; common._cfg["dry_run"] = True
ld.kill_strays()
check("dry_run sends no signal", SIGNALS == [] and 103 in PROCS)
del common._cfg["dry_run"]

# 4. not locked: enforce does nothing, even with app processes running
check("unlocked: enforce leaves the running app alone", ld.enforce() == [] and 103 in PROCS)

# 5. lock(): stops nginx, then the app, then the database; kills hand-started processes; no reboot asked here
CALLS.clear(); PROCS[104] = "frappe"
ok, msg = ld.lock("test", reboot=False)
stops = [c[3] for c in CALLS if c[:3] == ["systemctl", "disable", "--now"]]
check("lock stops nginx, supervisor, mariadb in that order", stops == ["nginx", "supervisor", "mariadb"])
check("lock stops hand-started processes", 103 not in PROCS and 104 not in PROCS and "frappe x2" in msg)
check("lock reports to Telegram", TOLD and TOLD[-1][0] == "db_locked")
check("state is locked", ld.state().get("locked") is True)

# 6. locked: someone starts the app by hand and turns supervisor back on -> stopped again + reported
TOLD.clear(); PROCS.update({105: "frappe", 202: "mysql"}); UNITS["supervisor"] = ["active", "enabled"]
fixed = ld.enforce()
check("breach: supervisor disabled again", UNITS["supervisor"] == ["inactive", "disabled"])
check("breach: hand-started processes stopped", 105 not in PROCS and 202 not in PROCS)
check("breach: reported once", len(TOLD) == 1 and TOLD[0][0] == "db_start_blocked")
check("breach text names the processes", any("frappe processes x1" in f and "mysql processes x1" in f for f in fixed))

# 7. locked and clean: nothing to fix
check("locked + clean: enforce finds nothing", ld.enforce() == [])

print("\nALL PASS" if not fails else f"\n{fails} FAILED")
sys.exit(1 if fails else 0)
