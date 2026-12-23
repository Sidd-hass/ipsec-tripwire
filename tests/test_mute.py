"""Offline test of mute / unmute in the Telegram relay (fake Telegram, no network). Run: python3 tests/test_mute.py"""
import os, sys, tempfile, time
d = tempfile.mkdtemp()
os.environ["SENTINEL_TELEGRAM_MUTE_FILE"] = os.path.join(d, "mute.json")
os.environ["TELEGRAM_ADMIN_IDS"] = "111"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from sentinel import telegram_relay as r

SENT = []
r.send = lambda text, chat=None, buttons=None: SENT.append(text) or len(SENT)
r.edit_text = lambda *a, **k: True
r.edit_buttons = lambda *a, **k: None
ADMIN = {"from": {"id": 111, "first_name": "Admin"}, "chat": {"id": 1}}
OTHER = {"from": {"id": 999, "first_name": "Mallory"}, "chat": {"id": 1}}
fails = 0

def check(name, cond):
    global fails
    print(("PASS " if cond else "FAIL ") + name)
    fails += 0 if cond else 1

def ev(kind, **k):
    return {"kind": kind, "ts": time.time(), **k}

EDGE = [ev("incident_opened", incident="a1", src="203.0.113.4", entry="frontend", detection="suricata:Misc Attack", level=1, mode="manual", trail=[]),
        ev("new_attacker", incident="a1", src="203.0.113.8", entry="frontend", detection="scanner-ua", detail="zgrab", level=1, mode="manual", trail=[]),
        ev("detection", incident="a1", src="203.0.113.4", sensor="frontend", detection="web-probe", level=1, mode="manual"),
        ev("ip_banned", src="203.0.113.4", sensor="frontend", reason="x", on=["frontend"], missing=[], days=7),
        ev("activity", src="203.0.113.4", node="frontend", path="/.env")]
ALWAYS = [ev("incident_opened", incident="b1", src="198.51.100.9", entry="frontend", detection="crypto-miner", level=3, mode="manual", trail=[]),
          ev("incident_opened", incident="c1", src="198.51.100.44", entry="gateway", detection="suricata:x", level=2, mode="manual", trail=[]),
          ev("detection", incident="d1", src="198.51.100.7", sensor="frontend", detection="suricata:y", level=1, auto_cut=True, mode="tiered"),
          ev("backend_detached", reason="test", by="Admin", results={}),
          ev("isolation_failed", reason="test", by="x", results={}),
          ev("backend_reattached", by="x", db_locked=True),
          ev("db_locked", node="pc", services=["mariadb"], clean=True),
          ev("db_unlocked", node="pc", services=["mariadb"]),
          ev("sensor_down", node="pc", sensor="agent", silent_for_s=300),
          ev("tunnel_down", node="proxy", tunnel="t3"),
          ev("ssh_login", node="proxy", user="root", src="198.51.100.11", how="key")]

# 1. not muted: everything goes out
for m in EDGE[:4] + ALWAYS[:1]:
    r.post_event(dict(m))
check("unmuted: edge alerts are sent", len(SENT) >= 4)

# 2. non-admin cannot mute
SENT.clear()
out = r.mute_cmd(OTHER, "mute")
check("non-admin refused", "not allowed" in out and not r.MUTE["on"])

# 3. admin mutes
out = r.mute_cmd(ADMIN, "mute")
check("admin mute -> muted message", "muted" in out and r.MUTE["on"] and r.MUTE["until"] == 0)
check("status shows MUTED", "MUTED" in r.mute_status_line())

# 4. while muted: noise held back, serious alerts still sent
SENT.clear()
for m in EDGE:
    if m["kind"] == "activity":
        check("activity muted", r.muted(dict(m)))
    else:
        r.post_event(dict(m))
check("edge alerts NOT sent while muted", SENT == [])
for m in ALWAYS:  # rendering of these is covered by test_render_all.py; here: the mute lets them through
    check(f"still sent while muted: {m['kind']} {m.get('detection', '')} lvl {m.get('level', '-')}", not r.muted(dict(m)))
check("held counter = 5", r.MUTE["held"] == 5 and r.MUTE["banned"] == 1 and len(r.MUTE["ips"]) == 2)

# 5. survives a restart (state file)
check("state saved to file", r.load_mute()["on"] and r.load_mute()["held"] == 5)

# 6. unmute shows the summary, then alerts flow again
out = r.mute_cmd(ADMIN, "/unmute@sentinel_bot")
check("unmute summary", "ON again" in out and "<b>5</b>" in out and not r.MUTE["on"])
SENT.clear(); r.post_event(dict(EDGE[0], incident="a2"))
check("after unmute edge alerts are sent", len(SENT) == 1)
check("unmute when not muted", "not muted" in r.mute_cmd(ADMIN, "unmute"))

# 7. timed mute + bad input
check("bad duration", "Use:" in r.mute_cmd(ADMIN, "mute 5x") and not r.MUTE["on"])
check("too long", "Use:" in r.mute_cmd(ADMIN, "mute 40d"))
out = r.mute_cmd(ADMIN, "mute 2h")
check("mute 2h", r.MUTE["on"] and 7190 < r.MUTE["until"] - time.time() <= 7200 and "2 h" in out)

# 8. the timer ends a timed mute (run one loop of mute_watch)
r.MUTE["until"] = time.time() - 1
calls = {"n": 0}
def one_sleep(_):
    calls["n"] += 1
    if calls["n"] > 1:
        raise SystemExit
real_sleep = r.time.sleep
r.time.sleep = one_sleep
SENT.clear()
try:
    r.mute_watch()
except SystemExit:
    pass
r.time.sleep = real_sleep
check("timer unmutes and posts it", not r.MUTE["on"] and SENT and "ON again" in SENT[0] and "the timer" in SENT[0])

# 9. help lists the commands
check("/help mentions mute", "mute" in r.handle_cmd("/help"))

print(f"\n{'ALL PASSED' if not fails else str(fails) + ' FAILED'}")
sys.exit(1 if fails else 0)
