"""Alert emission to the controller: non-blocking, deduplicated, retried."""
import queue, socket, threading, time, uuid
from .common import config, log, post_signed

L = log("alerts")
_q = queue.Queue()
_last = {}
DEDUP_SECONDS = 10


def emit(kind, severity, src, detail, sensor=None, extra=None):
    key = (kind, src)
    now = time.time()
    if now - _last.get(key, 0) < DEDUP_SECONDS:
        return
    _last[key] = now
    _q.put({"id": uuid.uuid4().hex, "ts": now, "kind": kind, "severity": severity, "src": src,
            "detail": detail[:500], "sensor": sensor or config().get("node", socket.gethostname()),
            **(extra or {})})


def activity(entry):
    """Post-detection breadcrumb: what a flagged attacker did next (no dedup)."""
    _q.put({"_activity": True, **entry})


def _worker():
    c = config()["controller"]
    base = f"http://{c['host']}:{c['port']}"
    while True:
        a = _q.get()
        url = base + ("/api/activity" if a.pop("_activity", False) else "/api/alerts")
        for attempt in range(20):  # keep trying ~10s; controller may be momentarily busy
            try:
                post_signed(url, a, timeout=1.5)
                if url.endswith("activity"):
                    break
                L.warning("ALERT sent %s sev=%s src=%s %s", a["kind"], a["severity"], a["src"], a["detail"][:80])
                break
            except Exception as e:
                L.error("alert delivery failed (%s), retrying", e)
                time.sleep(0.5)


threading.Thread(target=_worker, daemon=True).start()
