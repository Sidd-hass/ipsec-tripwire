"""Sentinel controller (SOAR). Lives on the isolated mgmt network.
 * receives signed alerts from every sensor
 * opens incidents and fires the kill switch on all targets in parallel (deadline: 5 s)
 * watchdog re-verifies isolation every few seconds and re-applies if anything drifted
 * the backend stays isolated until an admin resolves every incident and releases it
 * mode: tiered (default) | auto (cut on every alarm) | manual (always ask on Telegram) | hybrid (auto for high+)
   tiered: level 1 = attack seen at the edge -> attacker banned, alert, NO cut (an outsider can't switch us off)
           level 2 = it got further (gateway saw it, or critical)  -> alert with the Detach button
           level 3 = inside the core, or one of our own servers attacking -> cut automatically
 * the Telegram relay has its own token that can only read the state and DETACH, never release"""
import hmac, json, os, threading, time, uuid
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
from urllib.parse import urlsplit
from .common import JSONHandler, config, log, post_signed, serve

L = log("controller")
SEV = {"low": 1, "medium": 2, "high": 3, "critical": 4}
lock = threading.RLock()
pool = ThreadPoolExecutor(max_workers=16)
PULL_ACKS = {}  # pull agent -> its acknowledgement of the current cut order
DB = {"isolated": False, "isolating": False, "incidents": [], "events": [], "last_alert": 0, "mode": None}
MODES = ("tiered", "auto", "manual", "hybrid")
INSIDE_KINDS = {"malware", "outbound-connection", "file-change", "process-anomaly", "data-exfil",
                # host watch (someone is already inside a server) and outbound scans (looking for the next server)
                "intrusion-login", "account-change", "crypto-miner", "reverse-shell", "hack-tool", "new-listener",
                "lateral-movement", "outbound-scan"}
HB = {}  # node -> last heartbeat from its IDS agent
LEVEL_TEXT = {1: "blocked at the edge", 2: "got past the edge", 3: "inside the core"}


def mode():
    return DB.get("mode") or config()["policy"].get("mode", "auto")


def level(a):
    """How deep did the attack get? 3 = core / our own server attacking, 2 = past the edge, 1 = at the edge."""
    pol = config()["policy"]
    src, sensor = str(a.get("src", "")), a.get("sensor")
    if sensor in pol.get("core", []) or a.get("kind") in INSIDE_KINDS:
        return 3
    if any(src.startswith(n) for n in pol.get("internal_nets", [])):
        return 3  # the attack comes FROM one of our servers: it has been taken over (lateral movement)
    if sensor == "gateway" or a.get("severity") == "critical":
        return 2
    return 1


def always_cut(a):
    """Policy rules applied in EVERY mode (manual too): the attack is moving deeper along the chain, e.g. from the
    middleware towards the proxy, or from the proxy towards the PC. Then waiting for a button press is too slow.
    rule: {"sensors": [...], "kinds": [...], "from": [src prefixes] (optional)}"""
    src, sensor, kind = str(a.get("src", "")), a.get("sensor"), a.get("kind")
    for r in config()["policy"].get("always_cut", []):
        if sensor in r.get("sensors", []) and kind in r.get("kinds", []) and \
                (not r.get("from") or any(src.startswith(n) for n in r["from"])):
            return True
    return False


def auto_cut(a):
    if (a.get("late_s") or 0) > 60:
        return False  # happened a while ago (kept on the server while the controller was unreachable): a human decides
    if always_cut(a):
        return True
    m = mode()
    if m == "auto":
        return True
    if m == "hybrid":
        return SEV.get(a.get("severity"), 1) >= SEV["high"]
    if m == "tiered":
        return level(a) >= 3
    return False


def C():
    return config()["controller"]


def save():
    f = C().get("state_file", "/var/lib/sentinel/controller.json")
    os.makedirs(os.path.dirname(f), exist_ok=True)
    json.dump(DB, open(f + ".tmp", "w"), default=str)
    os.replace(f + ".tmp", f)


def load():
    try:
        DB.update(json.load(open(C().get("state_file", "/var/lib/sentinel/controller.json"))))
        DB["isolating"] = False
    except (OSError, ValueError):
        pass


_nq = __import__("queue").Queue()


def notify(kind, **data):
    """Forward an event to the Telegram relay (async, never blocks isolation)."""
    if config().get("notify", {}).get("relay_url"):
        _nq.put({"kind": kind, "ts": time.time(), **data})


def _notifier():
    while True:
        m = _nq.get()
        for _ in range(10):
            try:
                post_signed(config()["notify"]["relay_url"] + "/event", m, timeout=3)
                break
            except Exception as e:
                L.error("telegram relay unreachable: %s", e)
                time.sleep(2)


def profile(inc, src, sensor, now):
    """Per-attacker record: entry point, servers that saw it, detections, request trail."""
    atk = inc.setdefault("attackers", {})
    new = src not in atk
    p = atk.setdefault(src, {"first_seen": now, "entry": sensor, "sensors": [], "detections": [], "trail": []})
    if sensor not in p["sensors"]:
        p["sensors"].append(sensor)
    return p, new


def merge_trail(p, entries):
    seen = {(e["ts"], e["path"]) for e in p["trail"]}
    for e in entries:
        if (e["ts"], e["path"]) not in seen:
            p["trail"].append(e)
    p["trail"] = sorted(p["trail"], key=lambda e: e["ts"])[-100:]


def event(msg, **kw):
    e = {"ts": time.time(), "msg": msg, **kw}
    DB["events"] = (DB["events"] + [e])[-300:]
    L.warning("%s %s", msg, kw or "")


def targets():
    return config()["isolation"]["targets"]  # {name: "http://mgmt-ip:9100"}


def call(name, action, timeout):
    t = time.time()
    r = post_signed(targets()[name] + "/" + action, {}, timeout=timeout)
    return name, r, int((time.time() - t) * 1000)


def fire(action, deadline_s, per_call=2.0):
    """Call every target in parallel, retrying failures until the deadline."""
    start = time.time()
    end = start + deadline_s
    pending, results = set(targets()), {}
    while pending and time.time() < end:
        futs = {pool.submit(call, n, action, max(0.3, min(per_call, end - time.time()))): n for n in pending}
        while futs and time.time() < end:
            done, _ = wait(futs, timeout=end - time.time(), return_when=FIRST_COMPLETED)
            for f in done:
                n = futs.pop(f)
                try:
                    _, r, ms = f.result()
                    results[n] = {"ok": True, "ms": ms, "detail": r}
                    pending.discard(n)
                except Exception as e:
                    results[n] = {"ok": False, "error": str(e)}
        if pending:
            time.sleep(0.2)
    return results, int((time.time() - start) * 1000)


def pull_targets():
    return config()["isolation"].get("pull_targets", [])


def wait_pulls(t0):
    """Pull agents (PC, middleware) have no open port: they ask the controller every half second through their
    tunnel. Give them a short window to fetch the order and delete their own tunnel config, then the proxy
    cuts the tunnels. A server that doesn't answer in time is cut off anyway (its config may remain)."""
    names = pull_targets()
    if not names:
        return {}
    end = t0 + config()["isolation"].get("pull_wait_seconds", 3)
    while time.time() < end and not all(n in PULL_ACKS for n in names):
        time.sleep(0.05)
    return {n: ({"ok": True, "ms": PULL_ACKS[n]["ms"], "detail": PULL_ACKS[n]} if n in PULL_ACKS else
                {"ok": False, "error": "did not fetch the order before the cut; its own tunnel config may remain"})
            for n in names}


def isolate(reason, alert_ts=None, by=None):
    with lock:
        if DB["isolating"]:
            return
        DB["isolating"] = True
        DB["cut_started"] = time.time()
        PULL_ACKS.clear()
    try:
        t0 = time.time()
        pulled = wait_pulls(t0)  # servers that fetch the order over their tunnel: they cut BEFORE the proxy does
        left = max(1.0, config()["isolation"].get("deadline_seconds", 5) - (time.time() - t0))
        results, ms = fire("isolate", left)
        results.update(pulled)
        ms = int((time.time() - t0) * 1000)
        with lock:
            ok = all(r["ok"] for r in results.values())
            required = config()["isolation"].get("required", list(targets()))
            DB["isolated"] = all(results.get(n, {}).get("ok") for n in required)
            e2e = int((time.time() - alert_ts) * 1000) if alert_ts else None
            event("ISOLATION " + ("COMPLETE" if ok else "PARTIAL" if DB["isolated"] else "FAILED"),
                  reason=reason, by=by, fanout_ms=ms, alert_to_isolated_ms=e2e,
                  targets={n: r.get("ms", r.get("error")) for n, r in results.items()})
            if any("lockdown" in ((r.get("detail") or {}).get("steps") or {}) for r in pulled.values()):
                DB["db_locked"] = True  # the PC is stopping + locking its database: stays so until the admin key
            inc = DB["incidents"][-1] if DB["incidents"] and DB["incidents"][-1]["status"] == "open" else None
            if inc is not None and "isolation" not in inc:
                inc["isolation"] = {"ms": e2e, "results": results}
                inc["detached_at"] = time.time()
                if by:
                    inc["detached_by"] = by
            save()
        notify("backend_detached" if DB["isolated"] else "isolation_failed", reason=reason, by=by,
               incident=inc["id"] if inc else None, alert_to_isolated_ms=e2e, fanout_ms=ms,
               layers={n: {"ok": r["ok"], "ms": r.get("ms"),
                           "steps": sorted((r.get("detail") or {}).get("steps", {}).keys())}
                       for n, r in results.items()})
    finally:
        DB["isolating"] = False


# ---------------- automatic bans ----------------
# A high-severity attack on a real open service (TCP handshake completed, so the source address cannot be spoofed)
# gets its source banned on EVERY server at once: each server's IDS agent asks /api/bans every few seconds and
# applies new bans with fail2ban. Telegram is told after the servers confirm.
def ban_policy():
    p = config()["policy"]
    return {"on": p.get("auto_ban", False), "sev": SEV[p.get("ban_min_severity", "high")],
            "secs": p.get("ban_seconds", 7 * 86400), "never": set(p.get("never_ban", [])),
            "nodes": p.get("ban_nodes", []), "wait": p.get("ban_confirm_seconds", 8)}


def bannable(a):
    import ipaddress
    bp = ban_policy()
    if not bp["on"] or SEV.get(a.get("severity"), 1) < bp["sev"]:
        return False
    try:
        ip = ipaddress.ip_address(str(a.get("src", "")))
    except ValueError:
        return False
    if ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast or str(ip) in bp["never"]:
        return False
    # real TCP connection (not a spoofable single packet) made TO one of our open services. This also means our own
    # servers never need listing: they only talk to each other through the tunnels, never to a public open port.
    return a.get("proto") == "TCP" and bool(a.get("app")) and bool(a.get("inbound"))


def ban(a):
    ip, bp, now = str(a["src"]), ban_policy(), time.time()
    with lock:
        bans = DB.setdefault("bans", {})
        b = bans.get(ip)
        if b and b["until"] > now:
            return False
        bans[ip] = {"ts": now, "until": now + bp["secs"], "on": [], "sensor": a.get("sensor"),
                    "reason": f"{a.get('kind')}: {str(a.get('detail', ''))[:120]}"}
        event("AUTO-BAN", src=ip, sensor=a.get("sensor"), kind=a.get("kind"))
        save()
    threading.Thread(target=_ban_confirm, args=(ip,), daemon=True).start()
    return True


def _ban_confirm(ip):
    bp = ban_policy()
    end = time.time() + bp["wait"]
    while time.time() < end and not set(bp["nodes"]) <= set(DB["bans"][ip]["on"]):
        time.sleep(0.25)
    b = DB["bans"][ip]
    notify("ip_banned", src=ip, sensor=b["sensor"], reason=b["reason"], on=sorted(b["on"]),
           missing=sorted(set(bp["nodes"]) - set(b["on"])), days=round(bp["secs"] / 86400))


def active_bans():
    now = time.time()
    with lock:
        bans = DB.setdefault("bans", {})
        for ip in [ip for ip, b in bans.items() if b["until"] < now]:
            del bans[ip]
        return sorted(bans)


def on_alert(a):
    recv = time.time()
    pol = config()["policy"]
    banned = bannable(a) and ban(a)
    trigger = SEV.get(a.get("severity"), 1) >= SEV[pol.get("isolate_min_severity", "medium")]
    if not trigger:  # informational: logged, but never opens an incident or blocks release
        with lock:
            event("alert below threshold", sensor=a.get("sensor"), kind=a.get("kind"), sev=a.get("severity"))
        return
    with lock:
        DB["last_alert"] = recv
        inc = next((i for i in reversed(DB["incidents"]) if i["status"] == "open"), None)
        if inc is None:
            inc = {"id": uuid.uuid4().hex[:8], "opened": recv, "status": "open", "alerts": []}
            DB["incidents"].append(inc)
            event("INCIDENT OPENED", incident=inc["id"])
        trail = a.pop("trail", [])
        inc["alerts"] = (inc["alerts"] + [a])[-200:]
        p, new_attacker = profile(inc, a.get("src", "?"), a.get("sensor"), recv)
        merge_trail(p, trail)
        p["detections"] = (p["detections"] + [{"ts": recv, "kind": a.get("kind"), "sensor": a.get("sensor"),
                                               "severity": a.get("severity"), "detail": a.get("detail")}])[-50:]
        lvl = level(a)
        cut = auto_cut(a) and not DB["isolated"]
        inc["level"] = max(inc.get("level", 0), lvl)
        if len(inc["alerts"]) == 1 or new_attacker:
            notify("incident_opened" if len(inc["alerts"]) == 1 else "new_attacker", incident=inc["id"],
                   src=a.get("src"), entry=a.get("sensor"), detection=a.get("kind"), severity=a.get("severity"),
                   detail=a.get("detail"), trail=p["trail"][-10:], backend_isolated=DB["isolated"],
                   auto_cut=cut, mode=mode(), level=lvl, banned=banned, late_s=a.get("late_s"),
                   happened=a.get("ts"))
        else:
            notify("detection", incident=inc["id"], src=a.get("src"), sensor=a.get("sensor"),
                   detection=a.get("kind"), detail=a.get("detail"), backend_isolated=DB["isolated"],
                   auto_cut=cut, mode=mode(), level=lvl, banned=banned, late_s=a.get("late_s"),
                   happened=a.get("ts"))
        event("ALERT", sensor=a.get("sensor"), kind=a.get("kind"), sev=a.get("severity"), src=a.get("src"), level=lvl)
        save()
    if not cut:
        if not DB["isolated"]:
            if mode() == "tiered" and lvl == 1:
                event("attacker blocked at the edge, no cut needed", level=1, src=a.get("src"))
            else:
                event("waiting for an admin to decide", mode=mode(), level=lvl, sev=a.get("severity"))
        return
    if not DB["isolated"]:
        threading.Thread(target=isolate, args=(f"{a.get('kind')} from {a.get('src')} on {a.get('sensor')}", recv),
                         daemon=True).start()


def watchdog():
    """While isolated, verify every target still enforces isolation; re-apply on drift."""
    while True:
        time.sleep(config()["isolation"].get("watchdog_seconds", 5))
        if not DB["isolated"] or DB["isolating"]:
            continue
        drift = []
        for n in targets():
            try:
                _, r, _ = call(n, "status", 2)
                if not r.get("isolated") or r.get("enforced") is False:
                    drift.append(n)
            except Exception:
                pass  # unreachable while isolated is acceptable
        if drift:
            event("DRIFT DETECTED - re-isolating", targets=drift)
            DB["isolated"] = False
            isolate("watchdog drift: " + ",".join(drift))


def heartbeat_watch():
    """Every IDS agent reports every 30 s. Silence (agent killed, server down, tunnel down) or a stopped sensor
    (Suricata / fail2ban) is sent to Telegram once, and again when it comes back."""
    started, bad = time.time(), {}
    while True:
        time.sleep(10)
        pol, now = config()["policy"], time.time()
        limit = pol.get("silent_after_seconds", 120)
        for n in pol.get("heartbeat_nodes", []):
            h = HB.get(n)
            last = h["recv"] if h else started
            # while the backend is cut off, only the proxy can still reach the controller: silence is expected
            problems = {"agent": now - last > limit and not (DB["isolated"] and n != "proxy")}
            if h and not problems["agent"]:
                problems.update(suricata=h.get("suricata") is False, fail2ban=h.get("fail2ban") is False)
            for what, down in problems.items():
                if down and not bad.get((n, what)):
                    bad[(n, what)] = now
                    with lock:
                        event("SENSOR DOWN", node=n, sensor=what)
                        save()
                    notify("sensor_down", node=n, sensor=what, silent_for_s=int(now - last))
                elif not down and bad.get((n, what)):
                    since = bad.pop((n, what))
                    with lock:
                        event("SENSOR BACK", node=n, sensor=what)
                        save()
                    notify("sensor_back", node=n, sensor=what, down_for_s=int(now - since))


def release(force=False):
    pol = config()["policy"]
    with lock:
        open_inc = [i["id"] for i in DB["incidents"] if i["status"] == "open"]
        if open_inc:
            return 409, {"error": "unresolved incidents", "incidents": open_inc}
        quiet = pol.get("release_quiet_seconds", 60)
        left = quiet - (time.time() - DB["last_alert"])
        if left > 0 and not force:
            return 409, {"error": f"alerts seen recently; wait {int(left)}s more (or force)"}
    results, ms = fire("release", 20, per_call=10.0)
    with lock:
        if all(r["ok"] for r in results.values()):
            DB["isolated"] = False
        event("RELEASE " + ("COMPLETE" if not DB["isolated"] else "PARTIAL"), ms=ms,
              targets={n: r["ok"] for n, r in results.items()})
        last = next((i for i in reversed(DB["incidents"]) if i.get("detached_at")), None)
        save()
    notify("backend_reattached" if not DB["isolated"] else "release_partial",
           detached_for_s=int(time.time() - last["detached_at"]) if last else None, db_locked=DB.get("db_locked", False),
           targets={n: r["ok"] for n, r in results.items()})
    return 200, {"released": not DB["isolated"], "results": results}


class H(JSONHandler):
    def authed(self, relay_ok=False):
        """admin token: everything. relay token (Telegram): only read the state and detach."""
        auth = self.headers.get("Authorization", "")
        if hmac.compare_digest(auth, "Bearer " + config()["admin_token"]):
            return True
        rt = config().get("relay_token")
        if relay_ok and rt and hmac.compare_digest(auth, "Bearer " + rt):
            return True
        self.send_json(401 if relay_ok else 403, {"error": "admin token required"})
        return False

    def do_GET(self):
        p = urlsplit(self.path).path
        if p in ("/", "/dashboard"):
            data = open(os.path.join(os.path.dirname(__file__), "static", "dashboard.html"), "rb").read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            return self.wfile.write(data)
        if p == "/api/state" and self.authed(relay_ok=True):
            with lock:
                return self.send_json(200, {"isolated": DB["isolated"], "isolating": DB["isolating"], "mode": mode(),
                                            "incidents": DB["incidents"][-20:], "events": DB["events"][-60:],
                                            "bans": DB.get("bans", {}), "db_locked": DB.get("db_locked", False),
                                            "heartbeats": {n: int(time.time() - h["recv"]) for n, h in HB.items()}})

    def do_POST(self):
        p = urlsplit(self.path).path
        if p == "/api/alerts":
            a = self.signed_json()
            if a is not None:
                self.send_json(202, {"accepted": True})
                on_alert(a)
            return
        if p == "/api/pull":  # a pull agent asking "should I be cut?" (and acknowledging a cut order)
            m = self.signed_json()
            if m is None:
                return
            node = str(m.get("node", "?"))
            if m.get("ack") and (DB["isolating"] or DB["isolated"]):
                PULL_ACKS.setdefault(node, {"ms": int((time.time() - DB.get("cut_started", time.time())) * 1000),
                                            "steps": m.get("steps", {})})
            return self.send_json(200, {"isolated": bool(DB["isolated"] or DB["isolating"])})
        if p == "/api/bans":  # an IDS agent reporting bans it applied, and fetching the current ban list
            m = self.signed_json()
            if m is None:
                return
            node = str(m.get("node", "?"))
            with lock:
                for ip in m.get("applied", []):
                    b = DB.get("bans", {}).get(ip)
                    if b is not None and node not in b["on"]:
                        b["on"].append(node)
                        save()
            return self.send_json(200, {"bans": active_bans()})
        if p == "/api/heartbeat":  # an IDS agent saying "I'm alive" (+ whether Suricata / fail2ban run)
            h = self.signed_json()
            if h is None:
                return
            HB[str(h.get("node", "?"))] = {**h, "recv": time.time()}
            return self.send_json(200, {"ok": True})
        if p == "/api/health":  # infrastructure problems (not attacks), e.g. the IPsec tunnel dropped
            h = self.signed_json()
            if h is None:
                return
            self.send_json(202, {"accepted": True})
            with lock:
                event(h.get("kind", "health").upper().replace("_", " "), node=h.get("node"), down_for_s=h.get("down_for_s"))
                if h.get("kind") in ("db_locked", "db_unlocked"):
                    DB["db_locked"] = h["kind"] == "db_locked"
                save()
            notify(h.get("kind", "health"), **{k: v for k, v in h.items() if k != "kind"})
            return
        if p == "/api/activity":
            e = self.signed_json()
            if e is None:
                return
            self.send_json(202, {"accepted": True})
            with lock:
                inc = next((i for i in reversed(DB["incidents"]) if e.get("src") in i.get("attackers", {})), None)
                if inc:
                    merge_trail(inc["attackers"][e["src"]], [e])
                    save()
            if inc:
                notify("activity", incident=inc["id"], backend_isolated=DB["isolated"], **e)
            return
        body = json.loads(self.read_body() or b"{}")
        if p == "/api/isolate":
            if not self.authed(relay_ok=True):
                return
            if DB["isolated"]:
                return self.send_json(200, {"already": True})
            by = str(body.get("by", ""))[:80] or None
            with lock:  # cut by hand with no attack open: record it as its own incident
                if not (DB["incidents"] and DB["incidents"][-1]["status"] == "open"):
                    inc = {"id": uuid.uuid4().hex[:8], "opened": time.time(), "status": "open", "alerts": [],
                           "manual": True, "reason": str(body.get("reason", "manual"))[:200]}
                    DB["incidents"].append(inc)
                    event("INCIDENT OPENED", incident=inc["id"], manual=True, by=by)
                    save()
            threading.Thread(target=isolate, args=(str(body.get("reason", "manual"))[:200], None, by),
                             daemon=True).start()
            return self.send_json(202, {"isolating": True})
        if not self.authed():
            return
        if p == "/api/mode":
            if body.get("mode") not in MODES:
                return self.send_json(400, {"error": "mode must be one of " + ", ".join(MODES)})
            with lock:
                DB["mode"] = body["mode"]
                event("MODE CHANGED", mode=body["mode"])
                save()
            notify("mode_changed", mode=body["mode"])
            return self.send_json(200, {"mode": mode()})
        if p.startswith("/api/incidents/") and p.endswith("/resolve"):
            iid = p.split("/")[3]
            with lock:
                for i in DB["incidents"]:
                    if i["id"] == iid and i["status"] == "open":
                        i.update(status="resolved", resolved=time.time(), note=body.get("note", ""))
                        event("INCIDENT RESOLVED", incident=iid, note=body.get("note", ""))
                        notify("incident_resolved", incident=iid, note=body.get("note", ""))
                        save()
                        return self.send_json(200, i)
            return self.send_json(404, {"error": "no open incident " + iid})
        if p == "/api/release":
            code, r = release(bool(body.get("force")))
            return self.send_json(code, r)
        self.send_json(404, {"error": "unknown"})


def main():
    load()
    threading.Thread(target=watchdog, daemon=True).start()
    threading.Thread(target=heartbeat_watch, daemon=True).start()
    threading.Thread(target=_notifier, daemon=True).start()
    c = C()
    L.info("controller on %s:%s  isolated=%s mode=%s", c["bind"], c["port"], DB["isolated"], mode())
    serve(H, c["bind"], c["port"]).serve_forever()


if __name__ == "__main__":
    main()
