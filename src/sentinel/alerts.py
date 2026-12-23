"""Alert emission to the controller: non-blocking, deduplicated, retried."""
import json, os, queue, socket, threading, time, uuid
from .common import config, log, post_signed

L = log("alerts")
_q = queue.Queue()
_last = {}
DEDUP_SECONDS = 10


def emit(kind, severity, src, detail, sensor=None, extra=None, key=None):
    """key: what makes two alerts "the same" for the 10 s dedup (default: kind + source). Host-watch findings pass
    their own key, so two different files changed in the same second are both reported."""
    key = (kind, src, key)
    now = time.time()
    if now - _last.get(key, 0) < DEDUP_SECONDS:
        return
    _last[key] = now
    _q.put({"id": uuid.uuid4().hex, "ts": now, "kind": kind, "severity": severity, "src": src,
            "detail": detail[:500], "sensor": sensor or config().get("node", socket.gethostname()),
            **(extra or {})})


def notice(kind, **data):
    """Telegram-only message (no incident, no Detach button): e.g. an admin login, a config file edited, an agent
    heartbeat problem. Goes through the controller's /api/health endpoint."""
    _q.put({"_health": True, "kind": kind, "node": config().get("node", socket.gethostname()), "ts": time.time(),
            **data})


def activity(entry):
    """Post-detection breadcrumb: what a flagged attacker did next (no dedup)."""
    _q.put({"_activity": True, **entry})


# ---------------- keep and resend ----------------
# While the controller cannot be reached (e.g. t2/t3 cut by the kill switch, or a tunnel fault), alerts and notices
# are saved on THIS server and sent, oldest first, as soon as it answers again. They arrive marked "late"; a late
# alert never triggers an automatic cut (see controller.auto_cut). Activity breadcrumbs are not kept.
SPOOL_MAX = 5000            # lines kept at most (oldest dropped first)
DOWN_HOLD = 20              # after a failure, spool new alerts at once for this long instead of retrying each one
_spool_lock = threading.Lock()
_down_until = 0.0


SPOOL_FILE = None           # a process may set its own file (the isolation agent does: two writers, one file each)


def _spool_file():
    return SPOOL_FILE or config().get("ids", {}).get("spool_file", "/var/lib/sentinel/alert-spool.jsonl")


def _spool(path, a):
    f = _spool_file()
    try:
        with _spool_lock:
            os.makedirs(os.path.dirname(f), exist_ok=True)
            lines = open(f).read().splitlines() if os.path.exists(f) else []
            lines.append(json.dumps({"path": path, "msg": a}))
            lines = lines[-SPOOL_MAX:]
            tmp = f + ".tmp"
            with open(tmp, "w") as fh:
                fh.write("\n".join(lines) + "\n")
            os.chmod(tmp, 0o600)
            os.replace(tmp, f)
        L.warning("controller unreachable: kept %s %s for later (%d waiting)", path, a.get("kind"), len(lines))
    except OSError as e:
        L.error("could not keep the alert for later: %s", e)


def _flusher(base):
    """Every 10 s: if alerts are waiting, send them in order; stop at the first failure and keep the rest."""
    global _down_until
    while True:
        time.sleep(10)
        f = _spool_file()
        if not os.path.exists(f):
            continue
        with _spool_lock:
            try:
                lines = [l for l in open(f).read().splitlines() if l.strip()]
            except OSError:
                continue
            sent = 0
            for line in lines:
                try:
                    item = json.loads(line)
                except ValueError:
                    sent += 1
                    continue
                m = dict(item["msg"])
                m["late_s"] = int(time.time() - m.get("ts", time.time()))
                try:
                    post_signed(base + item["path"], m, timeout=3)
                except Exception:
                    break
                sent += 1
            rest = lines[sent:]
            try:
                if rest:
                    with open(f, "w") as fh:
                        fh.write("\n".join(rest) + "\n")
                else:
                    os.remove(f)
            except OSError as e:
                L.error("could not update the kept alerts: %s", e)
        if sent:
            _down_until = 0.0
            L.warning("controller reachable again: sent %d kept alert(s) late, %d still waiting", sent, len(rest))


def _worker():
    global _down_until
    c = config()["controller"]
    base = f"http://{c['host']}:{c['port']}"
    threading.Thread(target=_flusher, args=(base,), daemon=True).start()
    while True:
        a = _q.get()
        activity = a.pop("_activity", False)
        path = "/api/activity" if activity else "/api/health" if a.pop("_health", False) else "/api/alerts"
        url = base + path
        if time.time() < _down_until or (not activity and os.path.exists(_spool_file())):
            # controller known to be down, or older alerts still waiting: keep the order, queue behind them
            if not activity:
                _spool(path, a)
            continue
        for attempt in range(20):  # keep trying ~10s; controller may be momentarily busy
            try:
                post_signed(url, a, timeout=1.5)
                if path == "/api/alerts":
                    L.warning("ALERT sent %s sev=%s src=%s %s", a["kind"], a["severity"], a["src"], a["detail"][:80])
                break
            except Exception as e:
                L.error("alert delivery failed (%s), retrying", e)
                time.sleep(0.5)
        else:
            _down_until = time.time() + DOWN_HOLD
            if not activity:
                _spool(path, a)


threading.Thread(target=_worker, daemon=True).start()
