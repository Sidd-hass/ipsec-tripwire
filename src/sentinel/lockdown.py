"""Database lockdown (PC only), part of the Detach flow.

On Detach the isolation agent, after deleting the tunnel config, calls lock():
  1. stops the backend API and MariaDB (backend first, so no half-written requests hit a dying database),
  2. locks both units (systemd drop-in + flag file) and disables them: nothing can start them, not boot, not
     apt, not `systemctl start`, not Restart=,
  3. writes the lock file (what was enabled before, when, why),
  4. reboots the server (a few seconds later, so the logs and the "locked" message get out first).

After the reboot the agent finds the lock file and only ENFORCES it (no second reboot). While locked, a watchdog
checks every few seconds: if someone removes the lock rule or starts MariaDB or the backend without the admin key, it is stopped
and locked again and Telegram is told (once per 10 min).

The ONLY way back is the admin key:   python3 -m sentinel.lockdown unlock   (key read from stdin)
  - the server stores only a PBKDF2 hash of the key (config isolation_agent.lockdown.admin_key_hash),
  - a wrong key is refused (and slowed down), and Telegram is told,
  - the right key removes the lock, re-enables what was enabled before, starts MariaDB then the backend, checks both,
    clears the lock and tells Telegram.
Bringing the tunnels back (./sentinel restore) does NOT unlock the database: that is a separate, deliberate step.

Not encryption: root on this server can still remove the lock rule by hand. The watchdog undoes that and reports it,
and the admin key is the only proper unlock path.

Real PC (2026-12-25): services = mariadb, supervisor (the whole Frappe app), nginx (every web listener). The process
guard (guard_users = frappe, mysql) also stops anything of those users started BY HAND outside systemd, at lock time
and every few seconds while locked."""
import getpass, hashlib, hmac, json, os, secrets, subprocess, sys, threading, time
from .common import config, log

L = log("lockdown")
FAIL_DELAY = 3          # seconds added per wrong key in a row (slows guessing)


def cfg():
    return config().get("isolation_agent", {}).get("lockdown") or {}


def enabled():
    return bool(cfg().get("services"))


def lock_file():
    return cfg().get("lock_file", "/var/lib/sentinel/db-lock.json")


def state():
    try:
        return json.load(open(lock_file()))
    except (OSError, ValueError):
        return {"locked": False}


def save(s):
    f = lock_file()
    os.makedirs(os.path.dirname(f), exist_ok=True)
    tmp = f + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(s, fh)
    os.chmod(tmp, 0o600)
    os.replace(tmp, f)


def sh(cmd, timeout=30):
    if config().get("dry_run"):
        L.info("[dry-run] %s", cmd if isinstance(cmd, str) else " ".join(cmd))
        return True, "dry-run"
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, shell=isinstance(cmd, str))
        return p.returncode == 0, (p.stdout + p.stderr).strip()[:300]
    except Exception as e:
        return False, str(e)


def unit_state(svc):
    active = sh(["systemctl", "is-active", svc])[1].splitlines()[:1] or ["?"]
    en = sh(["systemctl", "is-enabled", svc])[1].splitlines()[:1] or ["?"]
    return active[0], en[0]


def tell(kind, **data):
    """Telegram via the controller; kept on disk and sent late while the tunnel is cut (it is, after a Detach)."""
    try:
        from . import alerts
        alerts.SPOOL_FILE = cfg().get("spool_file", "/var/lib/sentinel/lockdown-spool.jsonl")
        alerts.notice(kind, **data)
    except Exception as e:
        L.error("could not queue %s for Telegram: %s", kind, e)


# ---------------- admin key ----------------
def make_hash(key, iterations=300000):
    salt = secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", key.encode(), bytes.fromhex(salt), iterations).hex()
    return f"pbkdf2_sha256${iterations}${salt}${h}"


def check_key(key, stored):
    try:
        algo, it, salt, h = stored.split("$")
        assert algo == "pbkdf2_sha256"
        got = hashlib.pbkdf2_hmac("sha256", key.encode(), bytes.fromhex(salt), int(it)).hex()
    except Exception:
        return False
    return hmac.compare_digest(got, h)


# ---------------- lock / enforce / unlock ----------------
# How a service is locked: stopped, disabled, and a systemd drop-in
#   /etc/systemd/system/<service>.d/zz-sentinel-lock.conf  ->  ConditionPathExists=!/var/lib/sentinel/db-locked
# so systemd refuses to start it (boot, apt, `systemctl start`, Restart=) while the flag file exists. Works wherever
# the unit file lives (`systemctl mask` cannot lock a unit whose file is in /etc/systemd/system: custom backends).
DROPIN = "zz-sentinel-lock.conf"


def flag_file():
    return cfg().get("flag_file", "/var/lib/sentinel/db-locked")


def dropin_path(svc):
    unit = svc if "." in svc else svc + ".service"     # "mariadb" -> mariadb.service.d/ (systemd reads only that)
    return f"/etc/systemd/system/{unit}.d/{DROPIN}"


def write_lock_rules(services):
    f = flag_file()
    os.makedirs(os.path.dirname(f), exist_ok=True)
    open(f, "w").write("locked by Sentinel at Detach: unlock with the admin key (python3 -m sentinel.lockdown unlock)\n")
    for svc in services:
        os.makedirs(os.path.dirname(dropin_path(svc)), exist_ok=True)
        with open(dropin_path(svc), "w") as fh:
            fh.write("# Written by Sentinel lockdown (Detach). This service must not start until the admin key\n"
                     "# unlocks it: python3 -m sentinel.lockdown unlock\n"
                     f"[Unit]\nConditionPathExists=!{f}\n")
    sh(["systemctl", "daemon-reload"])


def rules_in_place(svc):
    return os.path.exists(flag_file()) and os.path.exists(dropin_path(svc))


# ---------------- process guard ----------------
# The unit lock stops systemd from starting a service, but a person could still start the app or the database by
# hand, outside systemd (as the frappe user: gunicorn, `bench start`, redis-server; as root: mysqld). While locked,
# NO process of the guarded users (config "guard_users", e.g. ["frappe", "mysql"]) may run: they get SIGTERM, then
# SIGKILL after "guard_grace" seconds (mysqld shuts down cleanly on SIGTERM).
def stray_pids():
    """[(user, pid)] of running processes owned by the guarded users."""
    out = []
    for u in cfg().get("guard_users", []):
        try:
            p = subprocess.run(["pgrep", "-u", u], capture_output=True, text=True, timeout=10)
        except Exception as e:
            L.error("guard: pgrep -u %s failed: %s", u, e)
            continue
        out += [(u, int(x)) for x in p.stdout.split() if x.isdigit()]   # pgrep exits 1 when none: fine
    return out


def _signal(pids, sig):
    for _, pid in pids:
        try:
            os.kill(pid, sig)
        except (ProcessLookupError, PermissionError):
            pass


def kill_strays(grace=None):
    """Stop every process of the guarded users. Returns {user: count found}. Waits for SIGTERM, then SIGKILLs."""
    found = stray_pids()
    if not found or config().get("dry_run"):
        return _count(found)
    grace = cfg().get("guard_grace", 30) if grace is None else grace
    _signal(found, 15)
    end = time.time() + grace
    while time.time() < end and stray_pids():
        time.sleep(1)
    left = stray_pids()
    if left:
        L.error("guard: still running after %d s, SIGKILL: %s", grace, left)
        _signal(left, 9)
    return _count(found)


def _count(pids):
    c = {}
    for u, _ in pids:
        c[u] = c.get(u, 0) + 1
    return c


def lock(reason="detach", reboot=True):
    """Lock the services (rule first, then stop + disable), then (optionally) reboot. Returns a step summary."""
    c = cfg()
    if not enabled():
        return None
    if state().get("locked"):
        enforce()
        return True, "already locked (enforced)"
    global _locking
    _locking = True                              # the watchdog must not call our own shutdown "a breach"
    t0 = time.time()
    services = c["services"]                     # order = start order (e.g. mariadb, backend)
    was = {s: unit_state(s)[1] for s in services}
    save({"locked": True, "since": time.time(), "reason": reason, "was_enabled": was, "failed_keys": 0})
    write_lock_rules(services)                   # from here on nothing can (re)start them
    out = []
    for s in reversed(services):                 # stop the backend before the database (clean MariaDB shutdown)
        ok, msg = sh(["systemctl", "disable", "--now", s], timeout=c.get("stop_timeout", 300))
        out.append(f"{s}: {'stopped+locked' if ok else 'FAILED ' + msg}")
    strays = kill_strays()                       # anything of the app/db users still running outside systemd
    if strays:
        out.append("stopped outside systemd: " + ", ".join(f"{u} x{n}" for u, n in strays.items()))
    # NEVER reboot while the database is still writing: wait until every service has really stopped (MariaDB has
    # flushed and closed its files). If one doesn't stop in time, skip the reboot: the tunnels are already cut and
    # the services are locked, so the server is isolated anyway.
    clean = _wait_stopped(services, c.get("stop_timeout", 300))
    _locking = False
    rb = bool(reboot and c.get("reboot", True) and clean)
    if reboot and c.get("reboot", True) and not clean:
        out.append("NOT rebooting: a service did not stop cleanly in time (still cut off and locked)")
    L.warning("DATABASE LOCKED in %d ms (%s)%s", (time.time() - t0) * 1000, "; ".join(out),
              ": rebooting" if rb else "")
    tell("db_locked", services=services, steps=out, rebooting=rb, clean=clean)
    if rb:
        threading.Thread(target=_reboot_later, args=(c.get("reboot_delay", 5),), daemon=True).start()
    return True, "; ".join(out) + ("; rebooting" if rb else "")


def _wait_stopped(services, seconds):
    end = time.time() + seconds
    while True:
        running = [s for s in services if unit_state(s)[0] in ("active", "activating", "deactivating", "reloading")]
        if not running or config().get("dry_run"):
            return True
        if time.time() > end:
            L.error("still running after %d s: %s", seconds, ", ".join(running))
            return False
        time.sleep(1)


def _reboot_later(delay):
    time.sleep(delay)           # let the log line and the queued message reach disk / the controller
    L.warning("rebooting now (database locked)")
    sh(["systemctl", "reboot"])


_locking = False                # True while lock() is stopping the services (not a breach)
_reported = {}                  # breach text -> last time reported (one Telegram message per 10 min per breach)
REPORT_EVERY = 600


def enforce(report=True):
    """While locked: rules in place, services stopped and disabled. Called at startup and by the watchdog."""
    if not enabled() or not state().get("locked") or _locking:
        return []
    services, fixed = cfg()["services"], []
    if not all(rules_in_place(s) for s in services):
        write_lock_rules(services)
        fixed.append("lock rule removed")
    for s in reversed(services):
        active, en = unit_state(s)
        if active in ("active", "activating", "reloading") or en == "enabled":
            sh(["systemctl", "disable", "--now", s], timeout=cfg().get("stop_timeout", 300))
            fixed.append(f"{s} (was {active}/{en})")
    strays = kill_strays()
    if strays:
        fixed.append("started by hand, stopped: " + ", ".join(f"{u} processes x{n}" for u, n in strays.items()))
    if fixed:
        text = ", ".join(fixed)
        L.error("LOCK BREACH: changed without the admin key, locked again: %s", text)
        if report and time.time() - _reported.get(text, 0) > REPORT_EVERY:
            _reported[text] = time.time()
            tell("db_start_blocked", services=fixed)
    return fixed


def watchdog(every=5):
    while True:
        time.sleep(every)
        try:
            enforce()
        except Exception as e:
            L.error("lock watchdog: %s", e)


def unlock(key):
    """Returns (ok, message). Only the right admin key removes the lock and starts the services again."""
    c, st = cfg(), state()
    if not enabled():
        return False, "no lockdown configured on this server"
    if not st.get("locked"):
        return False, "the database is not locked"
    if not check_key(key, c.get("admin_key_hash", "")):
        st["failed_keys"] = st.get("failed_keys", 0) + 1
        save(st)
        time.sleep(min(FAIL_DELAY * st["failed_keys"], 60))
        L.error("unlock REFUSED: wrong admin key (%d in a row)", st["failed_keys"])
        tell("db_unlock_refused", failed=st["failed_keys"])
        return False, "wrong admin key"
    # clear the lock BEFORE starting, or the watchdog would stop them again
    save({"locked": False, "since": time.time(), "unlocked_after_s": int(time.time() - st.get("since", time.time()))})
    for path in [flag_file()] + [dropin_path(s) for s in c["services"]]:
        try:
            os.remove(path)
        except FileNotFoundError:
            pass
    for s in c["services"]:
        sh(["systemctl", "unmask", s])           # older versions masked; harmless otherwise
        if st.get("was_enabled", {}).get(s) == "enabled":
            sh(["systemctl", "enable", s])
    sh(["systemctl", "daemon-reload"])
    out, healthy = [], True
    for s in c["services"]:                       # database first, then the backend
        ok, msg = sh(["systemctl", "start", s], timeout=c.get("start_timeout", 120))
        check = c.get("checks", {}).get(s)
        good = ok and _wait_healthy(check, c.get("check_seconds", 60)) if check else ok
        healthy &= good
        out.append(f"{s}: {'running' if good else 'NOT healthy ' + msg}")
    L.warning("DATABASE UNLOCKED with the admin key: %s", "; ".join(out))
    tell("db_unlocked", steps=out, healthy=healthy, locked_for_s=int(time.time() - st.get("since", time.time())))
    return healthy, "; ".join(out)


def _wait_healthy(check, seconds):
    end = time.time() + seconds
    while time.time() < end:
        if sh(check, timeout=10)[0]:
            return True
        time.sleep(2)
    return False


def status():
    st = state()
    units = {s: "/".join(unit_state(s)) for s in cfg().get("services", [])}
    return {**{k: v for k, v in st.items() if k != "was_enabled"}, "units": units}


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "status"
    if cmd == "status":
        print(json.dumps(status(), indent=1))
    elif cmd == "unlock":
        key = getpass.getpass("admin key: ") if sys.stdin.isatty() else sys.stdin.readline().strip()
        ok, msg = unlock(key)
        print(("UNLOCKED: " if ok else "NOT unlocked: ") + msg)
        _drain()
        sys.exit(0 if ok else 1)
    elif cmd == "hash":   # make the stored hash for a new admin key (run on the admin's laptop)
        print(make_hash(ask_new_key()))
    elif cmd == "set-key":   # on the PC as root: replace the admin key (also when the old one is lost)
        ok, msg = set_key(ask_new_key())
        print(msg)
        _drain()
        sys.exit(0 if ok else 1)
    else:
        print("usage: python3 -m sentinel.lockdown status | unlock | hash | set-key")
        sys.exit(2)


def ask_new_key():
    """Ask a NEW admin key twice (hidden), so a typo can never become the key. Exits if they differ / too short."""
    if sys.stdin.isatty():
        a, b = getpass.getpass("new admin key: "), getpass.getpass("same key again: ")
    else:
        a = b = sys.stdin.readline().strip()
    if a != b:
        sys.exit("the two keys differ: nothing changed")
    if len(a) < 12:
        sys.exit("use at least 12 characters: nothing changed")
    return a


def set_key(key):
    """Write the hash of a new admin key into this server's config (atomic, 600). Needs root. Works while locked:
    the lock stays as it is; unlock with the new key afterwards. The old key stops working at once."""
    from .common import CONFIG_PATH
    if not enabled():
        return False, "no lockdown configured on this server"
    try:
        with open(CONFIG_PATH) as f:
            c = json.load(f)
        c["isolation_agent"]["lockdown"]["admin_key_hash"] = make_hash(key)
        tmp = CONFIG_PATH + ".tmp"
        with open(tmp, "w") as f:
            json.dump(c, f, indent=1)
        os.chmod(tmp, 0o600)
        os.replace(tmp, CONFIG_PATH)
    except (OSError, ValueError, KeyError) as e:
        return False, f"NOT changed: {e}"
    L.warning("ADMIN KEY CHANGED on this server (old key no longer works)")
    tell("admin_key_changed", locked=bool(state().get("locked")))
    return True, ("new admin key set (the old one no longer works). "
                  + ("Now unlock with it: python3 -m sentinel.lockdown unlock" if state().get("locked") else
                     "The database is not locked; the new key is for the next unlock."))


def _drain(seconds=5):
    """Give the queued Telegram message a moment to leave (or reach the on-disk spool) before exiting."""
    try:
        from . import alerts
        end = time.time() + seconds
        while time.time() < end and not alerts._q.empty():
            time.sleep(0.2)
        time.sleep(0.5)
    except Exception:
        pass


if __name__ == "__main__":
    main()
