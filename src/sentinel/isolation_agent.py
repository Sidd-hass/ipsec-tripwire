"""Kill-switch agent (root). Runs on backend, proxy, gateway and (optionally) the KVM host.
Receives signed /isolate and /release commands from the controller over the mgmt network.

Layers, applied fastest-first:
  1. app      - flip the local gateway/proxy route switch (instant 503s)
  2. nftables - drop table: blocks peers or (backend) everything except the controller
  3. sockets  - kill established connections (ss -K)
  4. ipsec    - strongSwan: DELETE the tunnel config (no copy kept), unload conn + key, terminate the SAs.
                Release does not bring it back: the admin restores it with deploy/lab.sh tunnel-restore.
  5. link     - (hypervisor role) virsh domif-setlink <vm> <mac> down
  6. lockdown - (PC) stop + mask the backend API and MariaDB, lock them, reboot (see lockdown.py). They stay
                stopped after the reboot and after a release, until the admin key unlocks them.
State is persisted so the node stays isolated across agent restarts / reboots (fail closed).
Tunnel keeper (initiator side): while NOT isolated, checks the IPsec tunnel every 10 s and restarts it if it
dropped (e.g. a failed rekey), and reports down/restored to the controller -> Telegram."""
import json, os, subprocess, threading, time
from .common import JSONHandler, config, log, post_signed, serve
from . import lockdown

L = log("isolation")
lock = threading.Lock()


def cfg():
    return config()["isolation_agent"]


def state_file():
    return cfg().get("state_file", "/var/lib/sentinel/isolation.json")


def load_state():
    try:
        return json.load(open(state_file()))
    except (OSError, ValueError):
        return {"isolated": False}


def save_state(s):
    os.makedirs(os.path.dirname(state_file()), exist_ok=True)
    tmp = state_file() + ".tmp"
    json.dump(s, open(tmp, "w"))
    os.replace(tmp, state_file())


def run(cmd, timeout=3, stdin=None):
    if config().get("dry_run"):
        L.info("[dry-run] %s", cmd if isinstance(cmd, str) else " ".join(cmd))
        return True, "dry-run"
    try:
        p = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=timeout,
                           shell=isinstance(cmd, str))
        return p.returncode == 0, (p.stdout + p.stderr).strip()[:300]
    except Exception as e:
        return False, str(e)


def nft_ruleset(c):
    ctrl = config()["controller"]["host"]
    admin = ", ".join(c.get("admin_ips", [])) or "127.255.255.254"
    blocked = ", ".join(c.get("block_ips", [])) or "127.255.255.254"
    final = "drop" if c.get("full_lockdown") else "accept"
    return f"""
table inet sentinel_iso
delete table inet sentinel_iso
table inet sentinel_iso {{
  set blocked {{ type ipv4_addr; elements = {{ {blocked} }} }}
  chain input {{ type filter hook input priority -200; policy {final};
    iif lo accept
    ip saddr {ctrl} accept
    ip saddr {{ {admin} }} tcp dport 22 accept
    ip saddr @blocked counter drop
  }}
  chain output {{ type filter hook output priority -200; policy {final};
    oif lo accept
    ip daddr {ctrl} accept
    ip daddr {{ {admin} }} tcp sport 22 accept
    ip daddr @blocked counter drop
  }}
  chain forward {{ type filter hook forward priority -200; policy {final};
    ip saddr @blocked drop
    ip daddr @blocked drop
  }}
}}
"""


def app_switch(action):
    port = cfg().get("app_admin_port")
    if not port:
        return None
    try:
        post_signed(f"http://127.0.0.1:{port}/{action}", {}, timeout=1)
        return True, "ok"
    except Exception as e:
        return False, str(e)


def tunnels(only_cut=False):
    """This node's IPsec tunnels (a list; an older single-dict config is accepted too)."""
    v = cfg().get("ipsec") or []
    v = v if isinstance(v, list) else [dict(v, cut=True)]
    return [t for t in v if t.get("cut", True) or not only_cut]


def isolate(startup=False):
    c, steps = cfg(), {}
    t0 = time.time()
    r = app_switch("isolate")
    if r:
        steps["app"] = r
    if c.get("block_ips") or c.get("full_lockdown"):
        steps["nftables"] = run(["nft", "-f", "-"], stdin=nft_ruleset(c))
        ctrl = config()["controller"]["host"]
        if c.get("full_lockdown"):
            keep = " and ".join(f"not dst {a}" for a in [ctrl, "127.0.0.0/8"] + c.get("admin_ips", []))
            flt = f"'( {keep} )'"
        else:
            flt = "'( " + " or ".join(f"dst {ip}" for ip in c["block_ips"]) + " )'"
        steps["sockets"] = run(f"ss -K -t {flt}")
        run("conntrack -F", timeout=2)
    cut = tunnels(only_cut=True)
    if cut:
        # Remove the cut tunnels' config PERMANENTLY (peer IP + key): overwrite, then delete. No copy is kept;
        # only the admin can put it back (deploy/lab.sh tunnel-restore). Release does not restore it.
        for ip in cut:
            for f in (ip["conf"], ip["conf"] + ".isolated"):
                if os.path.exists(f) or config().get("dry_run"):
                    run(["shred", "-u", "-z", f])
        run(["swanctl", "--load-conns"], timeout=3)             # deleted conns are unloaded (others stay)
        run(["swanctl", "--load-creds", "--clear"], timeout=3)  # their keys leave strongSwan's memory
        # terminate in the background: the peer may already be cut off, so a clean DELETE can stall
        # for seconds; traffic is already blocked by app + nftables, the watchdog verifies the SA is gone
        for ip in cut:
            threading.Thread(target=run, args=(["swanctl", "--terminate", "--ike", ip["ike"], "--force",
                                                "--timeout", "1"], 5), daemon=True).start()
        steps["ipsec"] = (True, "deleted + unloaded: " + ", ".join(t["name"] for t in cut))
    for vm, mac in c.get("hypervisor_links", []):
        steps[f"link:{vm}:{mac}"] = run(["virsh", "-c", "qemu:///system", "domif-setlink", vm, mac, "down"])
    ms = int((time.time() - t0) * 1000)
    save_state({"isolated": True, "since": time.time()})
    if lockdown.enabled():
        # after the cut is saved: a reboot now comes back isolated AND locked. At startup: enforce, never reboot.
        steps["lockdown"] = lockdown.lock("detach", reboot=not startup)
    L.warning("ISOLATED in %d ms: %s", ms, steps)
    return {"isolated": True, "ms": ms, "steps": steps}


def bring_up_tunnel(ip, tries=20):
    """Peer may still be reloading its config: retry until the SA is ESTABLISHED."""
    for _ in range(tries):
        if load_state().get("isolated"):
            return  # re-isolated meanwhile: don't fight the kill switch
        run(["swanctl", "--initiate", "--child", ip["child"], "--timeout", "3"], timeout=5)
        if "ESTABLISHED" in run(["swanctl", "--list-sas", "--ike", ip["ike"]])[1] or config().get("dry_run"):
            L.info("IPsec tunnel %s re-established", ip["ike"])
            return
        time.sleep(1)
    L.error("IPsec tunnel %s did not come back up", ip["ike"])


def release():
    c, steps = cfg(), {}
    for vm, mac in c.get("hypervisor_links", []):
        steps[f"link:{vm}:{mac}"] = run(["virsh", "-c", "qemu:///system", "domif-setlink", vm, mac, "up"])
    cut = tunnels(only_cut=True)
    if cut:
        back = [t for t in cut if os.path.exists(t["conf"])]  # restored by hand before the release
        if back:
            run(["swanctl", "--load-all"], timeout=5)
            for t in back:
                if t.get("initiate"):
                    threading.Thread(target=bring_up_tunnel, args=(t,), daemon=True).start()
        gone = [t["name"] for t in cut if t not in back]
        steps["ipsec"] = (True, ("deleted at detach, restore by hand: " + ", ".join(gone)) if gone
                          else "tunnel configs present: started")
    if c.get("block_ips") or c.get("full_lockdown"):
        steps["nftables"] = run("nft delete table inet sentinel_iso 2>/dev/null; true")
    r = app_switch("release")
    if r:
        steps["app"] = r
    if lockdown.enabled() and lockdown.state().get("locked"):
        steps["lockdown"] = (True, "database stays LOCKED: unlock it with the admin key")
    save_state({"isolated": False, "since": time.time()})
    L.warning("RELEASED: %s", steps)
    return {"isolated": False, "steps": steps}


def enforced():
    """Verify the kill switch is really in place (used by controller watchdog)."""
    c = cfg()
    if config().get("dry_run"):
        return True
    if c.get("block_ips") or c.get("full_lockdown"):
        if not run(["nft", "list", "table", "inet", "sentinel_iso"])[0]:
            return False
    for t in tunnels(only_cut=True):
        ok, out = run(["swanctl", "--list-sas", "--ike", t["ike"]])
        if "ESTABLISHED" in out:
            return False
    for vm, mac in c.get("hypervisor_links", []):  # someone plugged the cable back in?
        ok, out = run(["virsh", "-c", "qemu:///system", "domif-getlink", vm, mac])
        if ok and " up" in out:
            return False
    return True


def health(kind, **data):
    try:
        post_signed(f"http://{config()['controller']['host']}:{config()['controller']['port']}/api/health",
                    {"kind": kind, "node": config().get("node"), **data}, timeout=3)
    except Exception as e:
        L.error("could not report %s to the controller: %s", kind, e)


def tunnel_keeper(ip, every=10):
    """Keep one tunnel up. A cut tunnel is left alone while isolated; a tunnel that is never cut (t1) is
    always kept up. A deleted config means the admin hasn't restored it yet: leave it alone."""
    down_since, reported = None, False
    while True:
        time.sleep(every)
        st = load_state()
        paused = ip.get("cut", True) and (st.get("isolated") or time.time() - st.get("since", 0) < 30)
        if paused or not os.path.exists(ip["conf"]):
            down_since, reported = None, False  # cut on purpose, release in progress, or config deleted
            continue                            # at detach (only the admin restores it)
        if "ESTABLISHED" in run(["swanctl", "--list-sas", "--ike", ip["ike"]])[1]:
            if down_since:
                L.warning("IPsec tunnel %s restored after %d s", ip["ike"], time.time() - down_since)
                health("tunnel_restored", tunnel=ip["ike"], down_for_s=int(time.time() - down_since))
            down_since, reported = None, False
            continue
        down_since = down_since or time.time()
        L.error("IPsec tunnel %s is down (not isolated): restarting it", ip["ike"])
        if not reported:
            health("tunnel_down", tunnel=ip["ike"])
            reported = True
        run(["swanctl", "--initiate", "--child", ip["child"], "--timeout", "3"], timeout=5)
        if ip.get("cut", True) and load_state().get("isolated"):  # kill switch fired meanwhile: undo
            run(["swanctl", "--terminate", "--ike", ip["ike"], "--force", "--timeout", "1"], timeout=3)


def puller(every):
    """Pull mode (servers with no open port: PC, middleware). Every `every` seconds ask the controller, through
    the tunnel, whether to be cut. On a cut order: acknowledge FIRST (the tunnel is about to disappear), then
    delete this server's own tunnel config. If the controller can't be reached, nothing happens: an outage or a
    flood must never delete anything."""
    c = config()["controller"]
    url = f"http://{c['host']}:{c['port']}/api/pull"
    node = config().get("node")
    while True:
        try:
            have = load_state().get("isolated", False)
            want = post_signed(url, {"node": node, "isolated": have}, timeout=2).get("isolated", False)
            if want and not have:
                L.warning("controller orders a cut: deleting this server's tunnel config")
                try:
                    steps = {"ipsec": "deleting " + ", ".join(t["name"] for t in tunnels(only_cut=True))}
                    if lockdown.enabled():
                        steps["lockdown"] = "stopping + locking " + ", ".join(lockdown.cfg()["services"]) + \
                                            (", then rebooting" if lockdown.cfg().get("reboot", True) else "")
                    post_signed(url, {"node": node, "ack": True, "steps": steps}, timeout=1)
                except Exception as e:
                    L.error("could not acknowledge (cutting anyway): %s", e)
                with lock:
                    isolate()
            elif have and not want:
                with lock:
                    release()
        except Exception:
            pass  # controller unreachable (tunnel down, cut, outage): change nothing
        time.sleep(every)


class H(JSONHandler):
    def do_POST(self):
        msg = self.signed_json()
        if msg is None:
            return
        with lock:
            if self.path == "/isolate":
                return self.send_json(200, isolate())
            if self.path == "/release":
                return self.send_json(200, release())
            if self.path == "/status":
                s = load_state()
                return self.send_json(200, {**s, "enforced": enforced() if s["isolated"] else None,
                                            "role": cfg()["role"]})
        self.send_json(404, {"error": "unknown"})


def main():
    c = cfg()
    if load_state().get("isolated"):
        L.warning("state says ISOLATED - re-applying kill switch at startup (fail closed)")
        isolate(startup=True)
    if lockdown.enabled():
        lockdown.enforce()  # locked before the reboot: make sure nothing started them during boot
        threading.Thread(target=lockdown.watchdog, daemon=True).start()
        L.info("database lockdown armed for %s (%s)", ", ".join(lockdown.cfg()["services"]),
               "LOCKED" if lockdown.state().get("locked") else "unlocked")
    if not config().get("dry_run"):
        for t in tunnels():
            if t.get("initiate"):
                threading.Thread(target=tunnel_keeper, args=(t,), daemon=True).start()
    if c.get("pull"):
        L.info("isolation agent role=%s in pull mode (asks the controller every %ss)", c["role"], c.get("pull_every", 0.5))
        puller(c.get("pull_every", 0.5))
        return
    L.info("isolation agent role=%s on %s:%s", c["role"], c["bind"], c["port"])
    serve(H, c["bind"], c["port"]).serve_forever()


if __name__ == "__main__":
    main()
