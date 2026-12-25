"""Telegram relay (runs on the KVM host, the only machine with internet).
 * receives signed events from the air-gapped controller -> posts them to your Telegram channel/group
 * attacker activity is batched (one message every few seconds, not one per request)
 * bot commands (only from the configured chat): /status  /incident [id]  /trail <ip>  /detach  /help
 * mute / unmute (admins): silence the outside-attacker and crawler alerts in Telegram. The controller still
   detects, bans and records everything; the Detach flow and every serious alert are always sent.
 * buttons under attack alerts: [Detach backend] -> "are you sure?" -> controller cuts the backend off.
   Only Telegram users listed in TELEGRAM_ADMIN_IDS may press them. Telegram can detach, never reconnect.
Env: TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID, TELEGRAM_ADMIN_IDS   (see build/uat/telegram.env)"""
import html, json, os, threading, time, urllib.parse, urllib.request
from datetime import datetime
from .common import JSONHandler, config, log, serve

L = log("telegram")
TOKEN, CHAT = os.environ.get("TELEGRAM_BOT_TOKEN", ""), os.environ.get("TELEGRAM_CHAT_ID", "")
API = os.environ.get("TELEGRAM_API_BASE", "https://api.telegram.org") + f"/bot{TOKEN}/"
ADMINS = {x.strip() for x in os.environ.get("TELEGRAM_ADMIN_IDS", "").split(",") if x.strip()}
BUTTON_TTL, CONFIRM_TTL = 600, 60  # seconds a Detach button / an "are you sure?" stays valid
BATCH, batch_lock = [], threading.Lock()
SERVER = {"frontend": "Frontend (public website)", "gateway": "API gateway", "proxy": "Proxy server",
          "backend": "Main backend", "db": "Database (MariaDB)", "hypervisor": "VM host", "controller": "Controller",
          "middleware": "Middleware (gateway)", "pc": "PC (main backend)"}
RES = {"main-backend": "the main backend", "frappe-cloud": "Frappe Cloud", "frontend": "the website pages", "gateway": "the gateway"}
OUTCOME = {"reached": "✅ got through", "blocked": "🛑 blocked", "banned": "⛔ blocked (attacker is banned)",
           "blocked-by-killswitch": "🔒 blocked (backend is cut off)"}
WHAT = {  # detection kind -> plain-English sentence
    "port-scan": "is scanning the server for open ports, like trying every door in a building",
    "stealth-scan": "is doing a hidden port scan using unusual network packets",
    "recon-probe": "is checking whether the server is alive, the first step of a scan",
    "sqli": "tried to break into the database by typing database commands into the website (SQL injection)",
    "xss": "tried to plant malicious script in the website (XSS)",
    "path-traversal": "tried to read private system files through the website",
    "cmd-injection": "tried to run its own commands on the server through the website",
    "sensitive-probe": "went looking for secret files such as passwords or configuration",
    "scanner-ua": "is using a known hacking tool",
    "dir-bruteforce": "is guessing hidden page addresses, one after another",
    "ssh-bruteforce": "is trying many passwords to log in to the server",
    "core-scan": "found a core server's public address and is scanning it directly (it should not even know it)",
    # inside a server (host watch)
    "intrusion-login": "LOGGED IN to the server (password or a key that is not an admin key)",
    "account-change": "a user account or password was added / changed",
    "file-change": "a security-critical file was changed (accounts, SSH keys, cron, services, Sentinel itself)",
    "malware": "a program appeared or runs from a temp folder or from memory (typical of malware)",
    "crypto-miner": "a crypto-miner is running (steals CPU)",
    "reverse-shell": "a shell is connected to the network: someone is remote-controlling the server",
    "process-anomaly": "a hacker-style command or a program started by the web server",
    "hack-tool": "a scanning / tunnelling hacking tool was started",
    "new-listener": "a new open port appeared (possible backdoor)",
    "outbound-connection": "a program that never talked to the internet before opened a connection out",
    "lateral-movement": "a program connected to another of our servers in a way never seen before",
    "outbound-scan": "the server itself is scanning other machines: someone inside is looking for the next server",
    "data-exfil": "a large amount of data was uploaded out of the server (possible data theft)",
}
INSIDE = {"intrusion-login", "account-change", "file-change", "malware", "crypto-miner", "reverse-shell",
          "process-anomaly", "hack-tool", "new-listener", "outbound-connection", "lateral-movement",
          "outbound-scan", "data-exfil"}
SENSOR = {"agent": "the Sentinel agent", "suricata": "Suricata (network IDS)", "fail2ban": "fail2ban"}
STEP = {  # (server, step) -> what the kill switch did
    "app": {"gateway": "stopped sending requests to the main backend", "proxy": "refuses to forward anything to the main backend"},
    "ipsec": "closed the encrypted tunnel",
    "nftables": {"backend": "firewall locked: only the controller and admins can reach it",
                 "_": "firewall now blocks the path to the main backend"},
    "sockets": "dropped every open connection",
    "link": "unplugged the main backend's network cable (virtual)",
    "lockdown": "stopping the backend + MariaDB, locking them (admin key needed), then rebooting",
}


def what(kind, detail=""):
    if kind.startswith("suricata:"):
        return f"set off a network intrusion rule: {detail}"
    s = WHAT.get(kind, f"did something suspicious ({kind})")
    if kind == "scanner-ua" and detail:
        s += f" ({detail.split(' ', 1)[-1][:40]})"
    return s


def step_text(server, step):
    if step.startswith("link"):
        step = "link"
    v = STEP.get(step, step)
    return v.get(server, v.get("_", step)) if isinstance(v, dict) else v


def esc(x):
    return html.escape(str(x))


def t(ts):
    return datetime.fromtimestamp(ts).strftime("%H:%M:%S")


def tg(method, **params):
    if "reply_markup" in params and not isinstance(params["reply_markup"], str):
        params["reply_markup"] = json.dumps(params["reply_markup"])
    if not TOKEN:
        L.warning("[no TELEGRAM_BOT_TOKEN] %s %s %s", method, str(params.get("text", ""))[:1500],
                  params.get("reply_markup", ""))
        return {}
    data = urllib.parse.urlencode(params).encode()
    with urllib.request.urlopen(API + method, data=data, timeout=35) as r:
        return json.loads(r.read())


def send(text, chat=None, buttons=None):
    """Send a message; returns the Telegram message id of the last part (or None)."""
    chunks = [text[i:i + 4000] for i in range(0, len(text), 4000)]  # Telegram limit 4096
    mid = None
    for n, chunk in enumerate(chunks):
        extra = {"reply_markup": {"inline_keyboard": buttons}} if buttons and n == len(chunks) - 1 else {}
        try:
            r = tg("sendMessage", chat_id=chat or CHAT, text=chunk, parse_mode="HTML",
                   disable_web_page_preview="true", **extra)
            mid = (r.get("result") or {}).get("message_id") if isinstance(r, dict) else None
            L.info("sent message %s (%d buttons) to chat %s", mid, sum(len(x) for x in (buttons or [])), chat or CHAT)
        except Exception as e:
            L.error("telegram send failed: %s", e)
    return mid


# One Telegram message per attack: later detections from the same incident are added to it
# instead of arriving as new messages with a second, identical Detach button.
ALERT_MSG, alert_lock = {}, threading.Lock()  # incident -> {"id", "text", "buttons", "seen"}


def edit_text(mid, text, buttons):
    try:
        tg("editMessageText", chat_id=CHAT, message_id=mid, text=text[:4000], parse_mode="HTML",
           disable_web_page_preview="true", reply_markup={"inline_keyboard": buttons or []})
        return True
    except Exception as e:
        L.error("could not update the alert message: %s", e)
        return False


def post_event(m):
    if muted(m):
        return
    k, inc = m["kind"], m.get("incident")
    with alert_lock:
        if k == "incident_opened":
            text, rows = render(m), buttons_for(m)
            mid = send(text, buttons=rows)
            if mid:
                ALERT_MSG[inc] = {"id": mid, "text": text, "buttons": rows,
                                  "seen": {m.get("detection")}}
            return
        a = ALERT_MSG.get(inc)
        if k == "detection" and m.get("detection") in INSIDE:
            a = None  # inside a server: always its own message, never folded into an older alert
        if k == "detection" and a:
            if m.get("detection") in a["seen"]:
                return  # same rule again: already in the message (and in the trail)
            a["seen"].add(m.get("detection"))
            a["text"] += (f"\n➕ Also: <code>{esc(m['src'])}</code> "
                          f"{esc(what(m['detection'], m.get('detail', '')))}.")
            if edit_text(a["id"], a["text"], a["buttons"]):
                return
        if k in ("backend_detached", "isolation_failed") and a and a["buttons"]:
            a["buttons"] = [[b for b in row if not b["callback_data"].startswith(("d:", "k:"))]
                            for row in a["buttons"]]
            a["buttons"] = [row for row in a["buttons"] if row]
            edit_buttons({"chat": {"id": CHAT}, "message_id": a["id"]}, a["buttons"])
    rows = buttons_for(m)
    if k == "detection" and ALERT_MSG.get(inc) and m.get("detection") not in INSIDE:
        rows = None  # never a second Detach button for the same incident
    send(render(m), buttons=rows)


# ---------------- mute / unmute ----------------
# "mute" silences only the NOISE in Telegram: attackers and crawlers seen at the edge (level 1), the "still trying"
# trails and the ban confirmations. Never muted: anything about the Detach flow (cut, reconnect, failed cut,
# database lock), attacks from inside a server, attacks past the edge (level 2/3), automatic cuts, blind spots,
# tunnels, logins, config changes. The controller is not affected: it still detects, bans and records everything.
MUTE_FILE = os.environ.get("SENTINEL_TELEGRAM_MUTE_FILE", "/var/lib/sentinel/telegram-mute.json")
NOISE_KINDS = {"incident_opened", "new_attacker", "detection", "activity", "ip_banned"}
REMIND_EVERY = 24 * 3600
mute_lock = threading.Lock()


def _mute_default():
    return {"on": False, "until": 0, "by": "", "since": 0, "reminded": 0,
            "held": 0, "kinds": {}, "ips": [], "banned": 0, "incidents": []}


def load_mute():
    try:
        with open(MUTE_FILE) as f:
            return {**_mute_default(), **json.load(f)}
    except (OSError, ValueError):
        return _mute_default()


def save_mute():
    try:
        tmp = MUTE_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(MUTE, f)
        os.replace(tmp, MUTE_FILE)
    except OSError as e:
        L.error("could not save the mute state to %s: %s (kept in memory)", MUTE_FILE, e)


MUTE = load_mute()


def is_noise(m):
    """True for the alerts 'mute' silences: outside attackers / crawlers at the edge, never the serious ones."""
    k = m.get("kind")
    if k not in NOISE_KINDS:
        return False
    if k in ("activity", "ip_banned"):
        return True
    if m.get("detection") in INSIDE:          # someone inside one of our servers: always sent
        return False
    if (m.get("level") or 1) >= 2:            # got past the edge: always sent
        return False
    if m.get("auto_cut") is True:             # this alert cut the backend automatically: always sent
        return False
    return True


def _held_summary(st):
    if not st["held"]:
        return "Nothing was held back."
    kinds = ", ".join(f"{v} {k.replace('_', ' ')}" for k, v in sorted(st["kinds"].items(), key=lambda x: -x[1]))
    ips = len(st["ips"])
    return (f"While muted: <b>{st['held']}</b> alert messages held back ({esc(kinds)}), from "
            f"<b>{ips}{'+' if ips >= 500 else ''}</b> addresses, <b>{st['banned']}</b> bans, "
            f"{len(st['incidents'])} incidents. All of it is recorded: /incident, /trail &lt;ip&gt;, ./sentinel status.")


def _dur(secs):
    secs = int(secs)
    d, h, mi = secs // 86400, secs % 86400 // 3600, secs % 3600 // 60
    return " ".join(x for x in (f"{d} d" if d else "", f"{h} h" if h else "", f"{mi} min" if mi or not (d or h) else "") if x)


def muted(m):
    """Called for every event: True = do not send it to Telegram (it is counted and logged instead)."""
    with mute_lock:
        if not MUTE["on"] or not is_noise(m):
            return False
        MUTE["held"] += 1
        MUTE["kinds"][m["kind"]] = MUTE["kinds"].get(m["kind"], 0) + 1
        if m.get("src") and m["src"] not in MUTE["ips"] and len(MUTE["ips"]) < 500:
            MUTE["ips"].append(m["src"])
        if m["kind"] == "ip_banned":
            MUTE["banned"] += 1
        if m.get("incident") and m["incident"] not in MUTE["incidents"] and len(MUTE["incidents"]) < 500:
            MUTE["incidents"].append(m["incident"])
        save_mute()
    L.info("muted (not sent to Telegram): %s %s %s", m.get("kind"), m.get("src", ""), m.get("detection", ""))
    return True


def parse_duration(arg):
    """'30m', '2h', '1d' -> seconds; None = until unmute."""
    if not arg:
        return None
    arg = arg.strip().lower()
    unit = {"m": 60, "h": 3600, "d": 86400}.get(arg[-1:])
    if not unit or not arg[:-1].isdigit() or not 0 < int(arg[:-1]) * unit <= 30 * 86400:
        raise ValueError
    return int(arg[:-1]) * unit


def set_mute(on, by, secs=None):
    """Turn the mute on/off; returns the text to post. on=False returns what was held back."""
    with mute_lock:
        was = dict(MUTE)
        now = time.time()
        if on:
            MUTE.update(_mute_default() if not was["on"] else {})
            MUTE.update({"on": True, "by": by, "since": was["since"] if was["on"] else now,
                         "until": now + secs if secs else 0, "reminded": now})
        else:
            MUTE.clear(); MUTE.update(_mute_default())
        save_mute()
    if on:
        until = f"for {_dur(secs)} (until {t(now + secs)})" if secs else "until someone sends <b>unmute</b>"
        L.warning("attack alerts muted by %s %s", by, "for %ss" % secs if secs else "until unmute")
        return (f"🔕 <b>Attacker and crawler alerts muted</b> by {esc(by)}, {until}.\n\n"
                "Still sent: Detach / reconnect / failed cut, database lock and unlock, anything from inside a "
                "server, attacks that get past the edge, automatic cuts, blind spots, tunnels down, logins.\n"
                "The backend still detects, bans and records every attack. Send <b>unmute</b> to turn them back on.")
    if not was["on"]:
        return "🔔 Attack alerts are not muted."
    L.warning("attack alerts unmuted by %s after %s", by, _dur(time.time() - was["since"]))
    return (f"🔔 <b>Attacker and crawler alerts are ON again</b> ({esc(by)}; muted for "
            f"{_dur(time.time() - was['since'])} by {esc(was['by'])}).\n" + _held_summary(was))


def mute_watch():
    """Ends a timed mute, and reminds once a day that alerts are still muted."""
    while True:
        time.sleep(30)
        try:
            now = time.time()
            with mute_lock:
                on, until, reminded, since = MUTE["on"], MUTE["until"], MUTE["reminded"], MUTE["since"]
            if not on:
                continue
            if until and now >= until:
                send(set_mute(False, "the timer"))
            elif now - reminded >= REMIND_EVERY:
                with mute_lock:
                    MUTE["reminded"] = now
                    summary = _held_summary(MUTE)
                    save_mute()
                send(f"🔕 Reminder: attacker and crawler alerts have been muted for {_dur(now - since)}. "
                     f"{summary}\nSend <b>unmute</b> to turn them back on.")
        except Exception as e:
            L.exception("mute watch: %s", e)


def mute_status_line():
    with mute_lock:
        if not MUTE["on"]:
            return "🔔 Attack alerts: on"
        until = f" until {t(MUTE['until'])}" if MUTE["until"] else " until unmute"
        return f"🔕 Attack alerts: MUTED by {esc(MUTE['by'])}{until} ({MUTE['held']} held back)"


# ---------------- buttons ----------------
def btn(label, action, arg=""):
    return {"text": label, "callback_data": f"{action}:{arg}:{int(time.time())}"[:64]}


def is_ip(src):
    """Inside-the-server alerts come from 'frontend itself' etc., not from an address: no trail to show for them."""
    import ipaddress
    try:
        ipaddress.ip_address(str(src))
        return True
    except ValueError:
        return False


def detach_buttons(incident="", src=""):
    # no "Show trail" button on any alert (removed 2026-12-22): /trail <ip> in the group still works
    return [[btn("🔴 Detach backend", "d", incident)], [btn("✅ Keep connected", "k", incident)]]


def buttons_for(m):
    """Which buttons go under an event message."""
    if m["kind"] in ("incident_opened", "new_attacker", "detection") and not m.get("backend_isolated") \
            and not m.get("auto_cut"):
        return detach_buttons(m.get("incident", ""), m.get("src", ""))
    return None


def trail_lines(trail):
    return "\n".join(f"• {t(e['ts'])}  opened <code>{esc(e['path'][:60])}</code> on {esc(RES.get(e['resource'], e['resource']))}"
                     f" → {esc(OUTCOME.get(e['outcome'], e['outcome']))}" for e in trail)


def touched(trail):
    reached = sorted({RES.get(e["resource"], e["resource"]) for e in trail if e["outcome"] == "reached"})
    tried = sorted({RES.get(e["resource"], e["resource"]) for e in trail} - set(reached))
    return reached, tried


def server(n):
    return SERVER.get(n, n)


def render_inside(m):
    k, srv = m["kind"], server(m.get("entry") or m.get("sensor") or "?")
    lines = [f"🚨🚨 <b>INSIDE the {esc(srv)}</b> at {t(m['ts'])}", "",
             f"<b>{esc(WHAT.get(m['detection'], m['detection']))}</b>", "",
             f"<code>{esc(str(m.get('detail', ''))[:600])}</code>"]
    if m.get("src") and not str(m["src"]).endswith("itself"):
        lines.append(f"Address involved: <code>{esc(m['src'])}</code>")
    lines += ["", "🚨 <b>Level 3: the server itself may be compromised.</b>"]
    if m.get("backend_isolated"):
        lines.append("🔒 The main backend is already cut off.")
    elif m.get("auto_cut"):
        lines.append("⏱ Cutting off the main backend now…")
    else:
        lines += ["⚠️ <b>The main backend is still connected.</b>",
                  "Press <b>Detach backend</b> to cut it off now, or <b>Keep connected</b> if this was you."]
    lines.append(f"<i>Incident {esc(str(m.get('incident'))[:4])}</i>")
    return "\n".join(lines)


def late_line(m):
    """Alert kept on a server while the controller was unreachable (e.g. tunnels cut), delivered afterwards."""
    if (m.get("late_s") or 0) <= 60:
        return ""
    when = t(m["happened"]) if m.get("happened") else "earlier"
    return (f"\n⏳ <b>Delivered late</b>: this happened at {when}, while the server could not reach the controller "
            f"(tunnels cut?). Not cut automatically: you decide.")


def render(m):
    return render_main(m) + (late_line(m) if m.get("kind") in ("incident_opened", "new_attacker", "detection") else "")


def render_main(m):
    k = m["kind"]
    if k in ("incident_opened", "new_attacker", "detection") and m.get("detection") in INSIDE:
        return render_inside(m)
    if k == "sensor_down":
        # NOT named "what": a local of that name would hide the what() helper in this whole function
        sensor_name = SENSOR.get(m.get("sensor"), m.get("sensor"))
        why = (f"has been silent for {m.get('silent_for_s', 0) // 60} min: stopped, crashed, or the server / tunnel is down"
               if m.get("sensor") == "agent" else "is not running")
        return (f"⚠️ <b>Blind spot on the {esc(server(m.get('node', '?')))}</b>: {esc(sensor_name)} {esc(why)}.\n"
                "An intruder may have switched it off. Check the server.")
    if k == "sensor_back":
        d = m.get("down_for_s") or 0
        return (f"✅ {esc(SENSOR.get(m.get('sensor'), m.get('sensor')))} on the {esc(server(m.get('node', '?')))} "
                f"is working again (it was down for {d // 60} min {d % 60} s).")
    if k == "ssh_login":
        return (f"🔑 Login on the {esc(server(m.get('node', '?')))}: <b>{esc(m.get('user'))}</b> from "
                f"<code>{esc(m.get('src'))}</code> ({esc(m.get('how'))}).")
    if k == "db_locked":
        return (f"🔒 <b>Database LOCKED on the {esc(server(m.get('node', '?')))}</b>: "
                f"{esc(', '.join(m.get('services', [])))} stopped and locked."
                + ("\n🔄 The server is <b>rebooting</b>. They stay stopped until unlocked with the admin key."
                   if m.get("rebooting") else
                   "\n⚠️ A service did not stop cleanly, so the server was <b>NOT rebooted</b> (it is still cut off and "
                   "locked). Check it." if m.get("clean") is False else
                   "\nThey stay stopped until unlocked with the admin key."))
    if k == "db_start_blocked":
        return (f"🚫 <b>Someone tried to start the locked database</b> on the {esc(server(m.get('node', '?')))} "
                f"without the admin key: {esc(', '.join(m.get('services', [])))}. Stopped and locked again.\n"
                "If this wasn't you, someone has root on that server.")
    if k == "db_unlock_refused":
        return (f"⛔ <b>Unlock refused</b> on the {esc(server(m.get('node', '?')))}: wrong admin key "
                f"({m.get('failed', 1)} in a row). The database stays locked.")
    if k == "db_unlocked":
        d = m.get("locked_for_s") or 0
        head = "🔓 <b>Database unlocked</b>" if m.get("healthy") else "⚠️ <b>Database unlocked but NOT healthy</b>"
        return (f"{head} on the {esc(server(m.get('node', '?')))} with the admin key "
                f"(locked for {d // 3600} h {d % 3600 // 60} min).\n" + esc("; ".join(m.get("steps", []))))
    if k == "admin_key_changed":
        return (f"🔑 <b>The admin key was changed on the {esc(server(m.get('node', '?')))}</b> (by root on that server). "
                "The old key no longer works. "
                + ("The database is still LOCKED: unlock it with the new key." if m.get("locked")
                   else "The database is not locked; the new key is for the next unlock.")
                + "\nNot you? Someone has root on that server: press Detach.")
    if k == "config_changed":
        return (f"📝 Config file {esc(m.get('change'))} on the {esc(server(m.get('node', '?')))}: "
                f"<code>{esc(m.get('path'))}</code>\nIf this wasn't you or your team, treat it as an intrusion.")
    if k in ("incident_opened", "new_attacker"):
        reached, tried = touched(m.get("trail", []))
        head = "🚨 <b>Attack detected</b>" if k == "incident_opened" else "🚨 <b>A second attacker appeared</b>"
        lines = [f"{head} on the <b>{esc(server(m['entry']))}</b> at {t(m['ts'])}", "",
                 f"The computer at <code>{esc(m['src'])}</code> {esc(what(m['detection'], m.get('detail', '')))}."]
        if reached or tried:
            lines.append("")
            if reached:
                lines.append(f"Before we noticed, it reached: <b>{esc(', '.join(reached))}</b>.")
            if tried:
                lines.append(f"It also tried: {esc(', '.join(tried))}.")
        lvl = m.get("level")
        if lvl and m.get("mode") == "tiered":
            lines += ["", LEVEL_LINE[lvl]]
        if m.get("banned"):
            lines += ["", f"⛔ <code>{esc(m['src'])}</code> is being <b>banned on all servers</b> right now (confirmation follows)."]
        if m.get("backend_isolated"):
            lines += ["", "🔒 The main backend is already cut off."]
        elif m.get("auto_cut", True):
            lines += ["", "⏱ Cutting off the main backend now…"]
        elif lvl == 1 and m.get("mode") == "tiered":
            lines += ["🟢 The main backend is still connected and safe: nothing to do.",
                      "Press <b>Detach backend</b> only if you want to cut it off anyway."]
        else:
            lines += ["", "⚠️ <b>The main backend is still connected.</b>",
                      "Press <b>Detach backend</b> to cut it off now, or <b>Keep connected</b> if this is a false alarm."]
        lines.append(f"<i>Incident {esc(m['incident'][:4])}</i>")
        return "\n".join(lines)
    if k == "backend_detached":
        ms = m.get("alert_to_isolated_ms")
        if m.get("by"):
            how = f"Detached by hand by <b>{esc(m['by'])}</b>."
        elif ms:
            how = f"It took {ms} milliseconds after the alarm."
        elif str(m.get("reason", "")).startswith("watchdog"):
            how = "Re-applied automatically because a protection layer had been undone."
        else:
            how = f"Reason: {esc(m.get('reason', 'manual'))}."
        lines = [f"🔒 <b>The main backend is now cut off</b> ({t(m['ts'])})", "", how, "", "What was done:"]
        for n, v in m["layers"].items():
            steps = [step_text(n, s) for s in v.get("steps") or []]
            lines.append(f"{'✅' if v['ok'] else '❌'} <b>{esc(server(n))}</b>: {esc('; '.join(steps) or 'done')}")
        lines += ["", "The website keeps working. The main backend stays cut off until an admin "
                      "cleans up and releases it.", f"<i>Incident {esc(str(m.get('incident'))[:4])}</i>"]
        return "\n".join(lines)
    if k == "isolation_failed":
        bad = [server(n) for n, v in m["layers"].items() if not v["ok"]]
        return (f"❌ <b>Could not fully cut off the main backend!</b>\nThese servers did not respond: "
                f"{esc(', '.join(bad))}.\nCheck them now over the VPN. The system keeps retrying.")
    if k == "ip_banned":
        on = ", ".join(server(n) for n in m.get("on", [])) or "no server yet"
        miss = m.get("missing") or []
        return (f"⛔ <b>Attacker banned</b>: <code>{esc(m['src'])}</code> is blocked on all ports for {m.get('days', 7)} days.\n"
                f"Seen on the <b>{esc(server(m.get('sensor', '?')))}</b>: {esc(m.get('reason', ''))}\n"
                f"✅ Applied on: {esc(on)}"
                + (f"\n⚠️ Not confirmed yet on: {esc(', '.join(server(n) for n in miss))} (it will retry)" if miss else ""))
    if k == "detection":
        return (f"⚠️ More suspicious activity on the <b>{esc(server(m['sensor']))}</b>: "
                f"<code>{esc(m['src'])}</code> {esc(what(m['detection'], m.get('detail', '')))}."
                + (" ⛔ Banned on all servers." if m.get("banned") else ""))
    if k == "incident_resolved":
        return f"🧹 An admin marked incident {esc(m['incident'][:4])} as cleaned up: “{esc(m.get('note'))}”."
    if k == "backend_reattached":
        d = m.get("detached_for_s")
        return ("🔓 <b>The main backend is connected again</b>" +
                (f" after being cut off for {d // 60} min {d % 60} s." if d is not None else ".") +
                ("\n🔒 The PC's <b>database is still LOCKED</b> (MariaDB + backend stopped). Unlock it with the "
                 "admin key: <code>./sentinel unlock-db</code>" if m.get("db_locked") else
                 "\nEverything is back to normal."))
    if k == "tunnel_down":
        return ("⚠️ <b>The encrypted tunnel to the main backend dropped</b> (no attack: this is a network fault).\n"
                "Users can't reach the main backend right now. Restarting it automatically…")
    if k == "tunnel_restored":
        d = m.get("down_for_s") or 0
        return f"✅ The encrypted tunnel to the main backend is back up (it was down for {d // 60} min {d % 60} s)."
    if k == "mode_changed":
        return "⚙️ Kill switch mode is now <b>" + esc(m["mode"]) + "</b>: " + esc(MODE_TEXT.get(m["mode"], ""))
    if k == "release_partial":
        return "⚠️ Reconnecting the main backend only partly worked, so the system will cut it off again for safety."
    return f"{esc(k)}: {esc(json.dumps(m)[:500])}"


LEVEL_LINE = {
    1: "🛡 <b>Level 1: blocked at the edge.</b> The attacker is banned and never got past the front door.",
    2: "⚠️ <b>Level 2: it got past the edge</b> (seen further inside). You decide whether to cut.",
    3: "🚨 <b>Level 3: inside the core</b> (or one of our own servers is attacking). This is a real compromise.",
}
MODE_TEXT = {"tiered": "attacks at the edge only ban the attacker; deeper ones ask you; anything inside the core is cut automatically",
             "auto": "the backend is cut off automatically on every attack",
             "manual": "nothing is cut automatically; you decide with the Detach button",
             "hybrid": "serious attacks are cut automatically; for the rest you decide with the Detach button"}


def flush_batches():
    while True:
        time.sleep(config().get("telegram", {}).get("activity_batch_seconds", 4))
        with batch_lock:
            items, BATCH[:] = list(BATCH), []
        if items:
            by_src = {}
            for e in items:
                by_src.setdefault(e["src"], []).append(e)
            for src, es in by_src.items():
                send(f"👣 <b>The attacker <code>{esc(src)}</code> is still trying</b>\n"
                     + trail_lines(es[-25:]) + (f"\n…and {len(es) - 25} more attempts" if len(es) > 25 else ""))


class H(JSONHandler):
    def do_POST(self):
        m = self.signed_json()
        if m is None:
            return
        self.send_json(202, {"ok": True})
        if m["kind"] == "activity":
            if muted(m):
                return
            with batch_lock:
                BATCH.append(m)
        else:
            post_event(m)


# ---------------- bot commands ----------------
def controller(path, body=None):
    """The relay's token can only read the state and detach (the controller enforces this)."""
    c = config()["controller"]
    req = urllib.request.Request(f"http://{c['host']}:{c['port']}{path}",
                                 data=json.dumps(body).encode() if body is not None else None,
                                 method="POST" if body is not None else "GET",
                                 headers={"Authorization": "Bearer " + config()["relay_token"],
                                          "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.loads(r.read())


def controller_state():
    return controller("/api/state")


def cmd_status():
    s = controller_state()
    open_inc = [i for i in s["incidents"] if i["status"] == "open"]
    lines = ["🔒 <b>The main backend is CUT OFF</b> (protected)." if s["isolated"]
             else "🟢 <b>All good: the main backend is connected.</b>"]
    lines.append(f"Mode: <b>{esc(s.get('mode', 'auto'))}</b> ({esc(MODE_TEXT.get(s.get('mode', 'auto'), ''))}).")
    lines.append("No open incidents." if not open_inc else f"Open incidents: {len(open_inc)}")
    for i in open_inc:
        lines.append(incident_summary(i, short=True))
    return "\n".join(lines)


def incident_summary(i, short=False):
    out = [f"\n<b>Incident {esc(i['id'][:4])}</b> ({'still open' if i['status'] == 'open' else 'cleaned up'}), "
           f"started at {t(i['opened'])}"]
    if i.get("detached_at"):
        out.append(f"Main backend cut off at {t(i['detached_at'])}, " +
                   (f"by hand by {esc(i['detached_by'])}." if i.get("detached_by")
                    else f"{i.get('isolation', {}).get('ms')} ms after the alarm."))
    if i.get("manual"):
        out.append(f"Cut by hand with /detach, no alert: {esc(i.get('reason', ''))}")
    for ip, p in i.get("attackers", {}).items():
        reached, tried = touched(p["trail"])
        kinds = sorted({d["kind"] for d in p["detections"]})
        out.append(f"\nAttacker <code>{esc(ip)}</code> came in through the <b>{esc(server(p['entry']))}</b> "
                   f"at {t(p['first_seen'])}.")
        out += [f"• It {esc(what(k))}." for k in kinds]
        out.append(f"• Seen by: {esc(', '.join(server(x) for x in p['sensors']))}.")
        out.append(f"• Reached: {esc(', '.join(reached) or 'nothing')}. Tried: {esc(', '.join(tried) or 'nothing else')}.")
        if not short and p["trail"]:
            out.append("\nWhat it did:\n" + trail_lines(p["trail"][-15:]))
    return "\n".join(out)


def handle(text):
    r = handle_cmd(text)
    return r if isinstance(r, tuple) else (r, None)


def handle_cmd(text):
    parts = text.strip().split()
    cmd = parts[0].split("@")[0].lower() if parts else ""
    try:
        if cmd == "/status":
            s = cmd_status() + "\n" + mute_status_line()
            return (s, None if "CUT OFF" in s else [[btn("🔴 Detach backend", "d")]])
        if cmd == "/incident":
            s = controller_state()
            inc = [i for i in s["incidents"] if len(parts) < 2 or i["id"] == parts[1]]
            return incident_summary(inc[-1]) if inc else "I can't find that incident."
        if cmd == "/trail" and len(parts) > 1:
            for i in reversed(controller_state()["incidents"]):
                if parts[1] in i.get("attackers", {}):
                    return f"Everything <code>{esc(parts[1])}</code> tried:\n" + trail_lines(i["attackers"][parts[1]]["trail"][-40:])
            return "I have no record of that address."
        if cmd in ("/help", "/start"):
            return ("/status: is the main backend connected or cut off?\n"
                    "/detach [reason]: cut the main backend off NOW, no alert needed\n"
                    "/incident: what happened in the latest attack\n"
                    "/trail &lt;ip&gt;: everything one attacker tried\n"
                    "mute [30m|2h|1d]: silence attacker and crawler alerts (the Detach flow and serious alerts still come)\n"
                    "unmute: turn them back on (shows what was held back)")
    except Exception as e:
        return f"⚠️ I can't reach the controller right now ({esc(e)})."
    return None


def edit_buttons(msg, rows):
    try:
        tg("editMessageReplyMarkup", chat_id=msg["chat"]["id"], message_id=msg["message_id"],
           reply_markup={"inline_keyboard": rows or []})
    except Exception as e:
        if "400" in str(e):  # usually "message is not modified": it had no buttons to remove
            L.info("buttons unchanged (%s)", e)
        else:
            L.error("could not update buttons: %s", e)


def on_button(cq):
    """A button was pressed. Only admins listed in TELEGRAM_ADMIN_IDS may act."""
    msg, user = cq.get("message") or {}, cq.get("from") or {}
    if str(msg.get("chat", {}).get("id")) != str(CHAT):
        return
    uid = str(user.get("id", ""))
    name = (user.get("first_name", "") + " " + user.get("last_name", "")).strip() or user.get("username") or uid
    who = f"{name} (Telegram id {uid})"

    def answer(text, alert=False):
        try:
            tg("answerCallbackQuery", callback_query_id=cq["id"], text=text, show_alert="true" if alert else "false")
        except Exception as e:
            L.error("answerCallbackQuery failed: %s", e)

    if uid not in ADMINS:
        L.warning("button pressed by a non-admin: %s", who)
        return answer(f"You are not allowed to do this. Your Telegram id is {uid}; "
                      "an admin can add it to TELEGRAM_ADMIN_IDS.", alert=True)
    try:
        action, arg, ts = (cq.get("data") or "").split(":", 2)
        age = time.time() - int(ts)
    except ValueError:
        return answer("Unknown button.")
    try:
        if action == "d":  # Detach -> ask to confirm
            if age > BUTTON_TTL:
                edit_buttons(msg, None)
                return answer("This button has expired. Send /status for a fresh one.", alert=True)
            if controller_state()["isolated"]:
                edit_buttons(msg, None)
                return answer("The main backend is already cut off.")
            edit_buttons(msg, [[btn("✅ Yes, cut it off now", "y", arg)], [btn("Cancel", "c", arg)]])
            return answer("Please confirm below.")
        if action == "y":  # confirmed -> tell the controller
            if age > CONFIRM_TTL:
                edit_buttons(msg, [[btn("🔴 Detach backend", "d", arg)]])
                return answer("You waited too long; press Detach again.", alert=True)
            r = controller("/api/isolate", {"reason": f"detached from Telegram by {who}", "by": name})
            edit_buttons(msg, None)
            L.warning("DETACH pressed by %s (incident %s)", who, arg or "-")
            if r.get("already"):
                return answer("The main backend was already cut off.")
            send(f"🔴 <b>{esc(name)}</b> pressed <b>Detach backend</b> at {t(time.time())}. "
                 "Cutting off the main backend now…")
            return answer("Cutting off the main backend now.")
        if action == "c":
            edit_buttons(msg, [[btn("🔴 Detach backend", "d", arg)]])
            return answer("Cancelled. Nothing was changed.")
        if action == "k":
            edit_buttons(msg, None)
            if arg in ALERT_MSG:
                ALERT_MSG[arg]["buttons"] = None
            L.warning("KEEP CONNECTED chosen by %s (incident %s)", who, arg or "-")
            send(f"👍 <b>{esc(name)}</b> chose to keep the main backend connected"
                 + (f" for incident {esc(arg[:4])}." if arg else ".")
                 + " You can still cut it off any time with /detach.")
            return answer("OK, keeping it connected.")
        if action == "t" and arg:
            reply, _ = handle(f"/trail {arg}")
            send(reply)
            return answer("Trail sent.")
    except Exception as e:
        L.error("button %s failed: %s", action, e)
        return answer(f"I can't reach the controller right now ({e}).", alert=True)
    answer("Unknown button.")


def sender(msg):
    """(allowed, short name, who-for-logs, refusal text). Groups: only TELEGRAM_ADMIN_IDS; channel posts are
    trusted (only channel admins can post in a channel)."""
    user = msg.get("from")
    if user:
        uid = str(user.get("id", ""))
        name = (user.get("first_name", "") + " " + user.get("last_name", "")).strip() or user.get("username") or uid
        if uid not in ADMINS:
            return (False, name, f"{name} ({uid})",
                    f"⛔ You are not allowed to do this. Your Telegram id is {esc(uid)}; "
                    "an admin can add it to TELEGRAM_ADMIN_IDS.")
        return True, name, f"{name} (Telegram id {uid})", ""
    name = msg.get("author_signature") or "a channel admin"
    return True, name, f"{name} (channel post)", ""


def mute_cmd(msg, text):
    """mute [30m|2h|1d] / unmute typed in the group."""
    ok, name, who, refusal = sender(msg)
    words = text.split()
    cmd = words[0].split("@")[0].lower().lstrip("/")
    if not ok:
        L.warning("%s from a non-admin: %s", cmd, who)
        return refusal
    if cmd == "unmute":
        return set_mute(False, name)
    try:
        secs = parse_duration(words[1] if len(words) > 1 else "")
    except ValueError:
        return "Use: <b>mute</b> (until unmute), or <b>mute 30m</b> / <b>mute 2h</b> / <b>mute 1d</b> (at most 30 days)."
    return set_mute(True, name, secs)


def detach_now(msg, text):
    """/detach [reason] typed in the channel: cut the backend off immediately, no alert or button needed.
    In a group the sender must be in TELEGRAM_ADMIN_IDS. In a channel only channel admins can post at all,
    so a channel post is trusted (Telegram doesn't say which admin posted it, only the signature if enabled)."""
    user = msg.get("from")
    if user:
        uid = str(user.get("id", ""))
        name = (user.get("first_name", "") + " " + user.get("last_name", "")).strip() or user.get("username") or uid
        if uid not in ADMINS:
            L.warning("/detach from a non-admin: %s (%s)", name, uid)
            return (f"⛔ You are not allowed to do this. Your Telegram id is {esc(uid)}; "
                    "an admin can add it to TELEGRAM_ADMIN_IDS.")
        who = f"{name} (Telegram id {uid})"
    else:
        name = msg.get("author_signature") or "a channel admin"
        who = f"{name} (channel post)"
    reason = text.split(None, 1)[1][:150] if len(text.split(None, 1)) > 1 else "no reason given"
    try:
        r = controller("/api/isolate", {"reason": f"/detach from Telegram by {who}: {reason}", "by": name})
    except Exception as e:
        return f"⚠️ I can't reach the controller right now ({esc(e)}). Nothing was cut."
    L.warning("/detach by %s: %s", who, reason)
    if r.get("already"):
        return "🔒 The main backend is already cut off."
    return (f"🔴 <b>{esc(name)}</b> sent <b>/detach</b> at {t(time.time())} ({esc(reason)}). "
            "Cutting off the main backend now…")


def poll_commands():
    offset = 0
    while True:
        try:
            r = tg("getUpdates", offset=offset, timeout=25,
                   allowed_updates='["message","channel_post","callback_query"]')
            for u in r.get("result", []):
                offset = u["update_id"] + 1
                if "callback_query" in u:
                    on_button(u["callback_query"])
                    continue
                msg = u.get("message") or u.get("channel_post") or {}
                if str(msg.get("chat", {}).get("id")) != str(CHAT):
                    continue  # ignore everyone except your channel/group
                text = msg.get("text", "").strip()
                first = text.split("@")[0].lower().split(" ")[0]
                if first in ("/detach", "detach"):
                    send(detach_now(msg, text))
                    continue
                if first in ("/mute", "mute", "/unmute", "unmute"):
                    send(mute_cmd(msg, text))
                    continue
                reply, rows = handle(text)
                if reply:
                    send(reply, buttons=rows)
        except (urllib.error.URLError, ConnectionError, TimeoutError, OSError) as e:
            L.warning("telegram connection dropped (%s); retrying", getattr(e, "reason", e))
            time.sleep(1)  # network blip: reconnect fast so a /detach isn't delayed
        except Exception as e:
            L.exception("getUpdates failed: %s", e)
            time.sleep(5)


def main():
    c = config()["telegram"]
    threading.Thread(target=flush_batches, daemon=True).start()
    threading.Thread(target=mute_watch, daemon=True).start()
    if MUTE["on"]:
        L.warning("attack alerts are MUTED (since %s, by %s)", t(MUTE["since"]), MUTE["by"])
    if TOKEN:
        threading.Thread(target=poll_commands, daemon=True).start()
    else:
        L.warning("TELEGRAM_BOT_TOKEN not set: messages are only logged")
    if not ADMINS:
        L.warning("TELEGRAM_ADMIN_IDS not set: nobody can use the Detach button yet")
    L.info("telegram relay on %s:%s -> chat %s", c["bind"], c["port"], CHAT or "(unset)")
    serve(H, c["bind"], c["port"]).serve_forever()


if __name__ == "__main__":
    main()
