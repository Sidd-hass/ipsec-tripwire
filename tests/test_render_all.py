"""Renders EVERY Telegram message type the relay can receive. Run before installing a relay change:
    SENTINEL_CONFIG=<any test config> python3 tests/test_render_all.py
A crash here (like the 2026-12-21 'what' shadowing bug that silently dropped 20 alerts) fails loudly."""
import os, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from sentinel import telegram_relay as r

now = time.time()
base = dict(ts=now, incident="ab12cd34", backend_isolated=False, auto_cut=False, mode="manual", trail=[], level=1)
detections = ["suricata:Web Application Attack", "port-scan", "stealth-scan", "recon-probe", "ssh-bruteforce",
              "core-scan", "scanner-ua", "unknown-kind"] + sorted(r.INSIDE)
msgs = []
for k in ("incident_opened", "new_attacker", "detection"):
    for det in detections:
        for src in ("203.0.113.5", "frontend itself"):
            msgs.append(dict(base, kind=k, src=src, entry="frontend", sensor="frontend", detection=det,
                             severity="high", detail="example detail", banned=(src[0].isdigit())))
    msgs.append(dict(base, kind=k, src="203.0.113.5", entry="pc", sensor="pc", detection="port-scan", severity="high",
                     detail="late example", late_s=900, happened=now - 900))
msgs += [dict(kind="ip_banned", ts=now, src="203.0.113.5", sensor="frontend", days=7, on=["frontend"], missing=["pc"],
              reason="x"),
         dict(kind="backend_detached", ts=now, reason="r", by=None, alert_to_isolated_ms=120, incident="ab12",
              layers={"proxy": {"ok": True, "ms": 50, "steps": ["ipsec"]}}),
         dict(kind="isolation_failed", ts=now, layers={"proxy": {"ok": False}}),
         dict(kind="incident_resolved", ts=now, incident="ab12cd34", note="n"),
         dict(kind="backend_reattached", ts=now, detached_for_s=75),
         dict(kind="backend_reattached", ts=now, detached_for_s=75, db_locked=True),
         dict(kind="tunnel_down", ts=now), dict(kind="tunnel_restored", ts=now, down_for_s=30),
         dict(kind="mode_changed", ts=now, mode="manual"), dict(kind="release_partial", ts=now),
         dict(kind="sensor_down", ts=now, node="pc", sensor="agent", silent_for_s=180),
         dict(kind="sensor_down", ts=now, node="pc", sensor="suricata"),
         dict(kind="sensor_back", ts=now, node="pc", sensor="suricata", down_for_s=65),
         dict(kind="ssh_login", ts=now, node="pc", user="root", src="203.0.113.5", how="admin key"),
         dict(kind="config_changed", ts=now, node="frontend", path="/etc/nginx/x.conf", change="changed"),
         dict(kind="db_locked", ts=now, node="pc", services=["mariadb", "pp-backend"], rebooting=True, clean=True),
         dict(kind="db_locked", ts=now, node="pc", services=["mariadb"], rebooting=False, clean=False),
         dict(kind="db_start_blocked", ts=now, node="pc", services=["mariadb (was active/disabled)"]),
         dict(kind="db_unlock_refused", ts=now, node="pc", failed=2),
         dict(kind="db_unlocked", ts=now, node="pc", steps=["mariadb: running"], healthy=True, locked_for_s=4000),
         dict(kind="db_unlocked", ts=now, node="pc", steps=["pp-backend: NOT healthy"], healthy=False),
         dict(kind="admin_key_changed", ts=now, node="pc", locked=True),
         dict(kind="admin_key_changed", ts=now, node="pc", locked=False),
         dict(kind="something_new", ts=now)]
bad = 0
for m in msgs:
    try:
        assert r.render(m).strip()
        r.buttons_for(m)
    except Exception as e:
        bad += 1
        print(f"FAIL {m['kind']} / {m.get('detection')} / {m.get('src')}: {type(e).__name__}: {e}")
print(f"{len(msgs)} messages rendered, {bad} failed")
sys.exit(1 if bad else 0)
