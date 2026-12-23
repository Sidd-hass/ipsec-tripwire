#!/usr/bin/env python3
"""Builds the UAT alert / kill-switch bundle in build/uat/ (one folder per server, copied by hand with scp).

UAT layout (see UAT-SETUP.md):
  frontend 203.0.113.10  -- t1 --  middleware 203.0.113.20  -- t2 --  proxy 198.51.100.30  -- t3 --  PC 198.51.100.40
The frontend runs only the IDS agent (t1 is never cut). It knows only the middleware's tunnel address, so it sends
its alerts to 172.31.1.2:9000, where the middleware's nginx forwards POST /api/alerts (nothing else) to the
controller through t2 (deploy/uat/nginx/middleware-sentinel-alerts.conf).
The controller, the Telegram relay and the only kill-switch agent run on the PROXY. The kill switch cuts
t2 and t3 there (deletes the proxy's own t2.conf / t3.conf), so the PC and middleware need no inbound port.
Mode "manual": nothing is cut automatically; every alert carries a Detach button and /detach works any time.

Secrets are generated once into build/uat/secrets.json (chmod 600) and reused on every run. Nothing is printed."""
import subprocess, json, os, secrets, shutil, stat, textwrap

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "build", "uat")
CTRL_PORT, AGENT_PORT, RELAY_PORT = 9000, 9100, 9300

SERVERS = {
    # name: public card (Suricata watches only this), tunnel cards (scan detector), controller address it uses
    "proxy": {"pub": "eth0", "tun": ["ipsec-t2", "ipsec-t3"], "ctrl": "127.0.0.1"},
    "middleware": {"pub": "enp6s18", "tun": ["ipsec-t1", "ipsec-t2"], "ctrl": "172.31.2.2"},
    "pc": {"pub": "ens3", "tun": ["ipsec-t3"], "ctrl": "172.31.3.1"},
    # frontend: user-space IPsec (Dirty Frag block kept), so the tunnel card is the TUN card ipsec0
    "frontend": {"pub": "ens3", "tun": ["ipsec0"], "ctrl": "172.31.1.2"},
}
# Ports really open to the internet per server (firewall + listener). Suricata alerts for any other port are probes
# the firewall already dropped, so the IDS agent does not forward them. UDP 443 = the tunnels.
ADMIN_PUBKEYS = ["~/.ssh/uat_ed25519.pub"]  # read on this laptop at build time; only the fingerprint goes out
# the admin laptop's three public addresses (multi-WAN office line, 2026-12-21). Never auto-banned; a password login
# from them is a notice, not an incident. Admin addresses only: never a server's address.
ADMIN_IPS = ["192.0.2.11", "192.0.2.12", "192.0.2.13"]
# addresses that must NEVER be auto-banned, whatever an alert says: the servers' own DNS resolvers (their replies can
# look like a scan) and Frappe Cloud (dev1 / dev2 behind it). Banning any of them breaks the site.
SAFE_IPS = ["8.8.8.8", "8.8.4.4", "1.1.1.1",          # frontend / middleware / PC resolvers
            "192.0.2.53", "192.0.2.54",        # proxy resolvers (its hosting provider)
            "192.0.2.70"]                          # Frappe Cloud (app-dev1 / app-dev2)
KNOWN_OUT = {
    "frontend": ["/usr/sbin/nginx|172.31.1.2|443"],                                  # site -> middleware (t1)
    "middleware": ["/usr/sbin/nginx|public|443",                                     # dev1 (Frappe Cloud)
                   "/usr/sbin/nginx|172.31.2.2|443", "/usr/sbin/nginx|172.31.2.2|9000"],  # chain + alert forwarder
    "proxy": ["/usr/sbin/nginx|172.31.3.2|443"],                                     # chain -> PC (t3)
    "pc": ["/usr/sbin/nginx|public|443"],                                            # dev2 (Frappe Cloud)
}
OPEN_PORTS = {"frontend": [22, 80, 443], "middleware": [22, 443], "proxy": [22, 443], "pc": [22, 443]}


def write(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)


def load_secrets():
    p = os.path.join(OUT, "secrets.json")
    if os.path.exists(p):
        return json.load(open(p))
    s = {k: secrets.token_hex(32) for k in ("shared_secret", "admin_token", "relay_token")}
    write(p, json.dumps(s, indent=2) + "\n", 0o600)
    return s


def ids(node):
    return {"interfaces": SERVERS[node]["tun"], "allowlist": [], "scan_window": 5, "scan_threshold": 8,
            "suricata_eve": "/var/log/suricata/eve.json", "suricata_open_ports": OPEN_PORTS[node],
            # apply the controller's ban list with fail2ban (recidive jail: all ports) every 2 seconds
            "ban_every": 2, "ban_jail": "recidive",
            "suricata_ignore_categories": ["Generic Protocol Command Decode", "Not Suspicious Traffic",
                                           "Unknown Traffic"],
            # SSH password guessing from the internet is constant noise until SSH is limited to admin IPs:
            # off for now (a path that never exists). Re-enable with "/var/log/auth.log".
            "auth_log": "/nonexistent/ssh-alerts-disabled",
            # case 2: THIS server scanning others (someone inside looking for the next server), on every card
            "outbound_scan": {"window": 10, "threshold": 20},
            # case 3: the proxy and the PC should be invisible on the internet; a scan of their public card
            # (found at run time from the default route) is reported. The frontend/middleware get that noise all day.
            **({"core_scan": {"iface": "auto", "window": 60, "threshold": 12}} if node in ("proxy", "pc") else {}),
            "hostwatch": hostwatch(node)}


def admin_keys():
    """Fingerprints (public, not secret) of the admin SSH keys: logins with them are not intrusions."""
    out = []
    for f in ADMIN_PUBKEYS:
        f = os.path.expanduser(f)
        if os.path.exists(f):
            r = subprocess.run(["ssh-keygen", "-lf", f], capture_output=True, text=True)
            if r.returncode == 0:
                out.append(r.stdout.split()[1])
    return out


def hostwatch(node):
    """Inside-the-server checks (src/sentinel/hostwatch.py). Read-only on the server."""
    return {"internal_nets": ["172.31."],
            "login_log": "/var/log/auth.log",
            "admin_keys": admin_keys(),
            "admin_ips": ADMIN_IPS,       # password logins from these are a notice, not an incident
            "notify_admin_logins": False,  # True: a Telegram notice for every admin-key login too
            "learn_seconds": 900,          # first 15 min after the first start: learn normal outbound / listening use
            "baseline_file": "/var/lib/sentinel/hostwatch-baseline.json",
            "files_state": "/var/lib/sentinel/hostwatch-files.json",
            "web_users": ["www-data", "nginx"],
            "cpu_percent": 90, "cpu_minutes": 5,
            "cpu_allow": ["Suricata-Main", "suricata", "apt", "apt-get", "dpkg", "unattended-upgr", "http", "https",
                          "gzip", "xz", "update-initramf", "mandb", "snapd", "fail2ban-server", "suricata-update"],
            "exfil_mb": 200, "exfil_window_seconds": 600,
            "heartbeat_every": 30,
            # expected traffic of the chain itself, so it never depends on what happened during learning
            # (key format: program|tunnel address|port, or program|public|port)
            "known_out": KNOWN_OUT[node]}


def config(node, S):
    c = {"node": node, "shared_secret": S["shared_secret"], "dry_run": False,
         "controller": {"host": SERVERS[node]["ctrl"], "port": CTRL_PORT}, "ids": ids(node)}
    if node == "frontend":
        return c  # alerts only: no kill-switch agent (t1 is never cut)
    if node != "proxy":
        # pull mode: no listening port; asks the controller through its tunnel and, on a cut order, deletes its
        # own tunnel config (no firewall change: the PC's ufw stays as it is)
        t = {"middleware": {"name": "t2", "initiate": False}, "pc": {"name": "t3", "initiate": True}}[node]
        c["isolation_agent"] = {"role": node, "pull": True, "pull_every": 0.5,
                                "state_file": "/var/lib/sentinel/isolation.json",
                                "ipsec": [{"name": t["name"], "conf": f"/etc/swanctl/conf.d/{t['name']}.conf",
                                           "ike": t["name"], "child": t["name"] + "-child",
                                           "initiate": t["initiate"], "cut": True}]}
        return c
    c["controller"].update(bind="0.0.0.0", state_file="/var/lib/sentinel/controller.json")
    c.update({
        "admin_token": S["admin_token"], "relay_token": S["relay_token"],
        "notify": {"relay_url": f"http://127.0.0.1:{RELAY_PORT}"},
        "telegram": {"bind": "127.0.0.1", "port": RELAY_PORT, "activity_batch_seconds": 4},
        "policy": {"mode": "manual", "isolate_min_severity": "high", "core": [],
                   "internal_nets": ["172.31."], "release_quiet_seconds": 60,
                   # high-severity attack on an open service (real TCP connection) -> source banned on all servers
                   "auto_ban": True, "ban_min_severity": "high", "ban_seconds": 7 * 86400,
                   "ban_nodes": ["frontend", "middleware", "proxy", "pc"], "ban_confirm_seconds": 8,
                   # admin / office IPs only. No server IPs here: no server may hold another server's public IP.
                   "never_ban": ADMIN_IPS + SAFE_IPS,
                   # every agent reports every 30 s; silence or a stopped Suricata / fail2ban -> Telegram
                   # case 3, cut automatically even in manual mode (the attack is moving deeper):
                   #  * the proxy or the PC sees a scan / probe coming out of a tunnel (middleware -> proxy,
                   #    proxy -> PC, or backwards)
                   #  * the middleware, the proxy or the PC itself starts scanning other machines
                   # The frontend (case 2) never triggers this: its alerts carry the Detach button, and /detach works.
                   "always_cut": [
                       {"sensors": ["proxy", "pc"], "from": ["172.31."],
                        "kinds": ["port-scan", "stealth-scan", "recon-probe"]},
                       {"sensors": ["middleware", "proxy", "pc"], "kinds": ["outbound-scan"]}],
                   "heartbeat_nodes": ["frontend", "middleware", "proxy", "pc"], "silent_after_seconds": 120},
        "isolation": {"targets": {"proxy": f"http://127.0.0.1:{AGENT_PORT}"}, "required": ["proxy"],
                      "pull_targets": ["middleware", "pc"], "pull_wait_seconds": 3,
                      "deadline_seconds": 5, "watchdog_seconds": 5},
        "isolation_agent": {
            "role": "proxy", "bind": "127.0.0.1", "port": AGENT_PORT,
            "state_file": "/var/lib/sentinel/isolation.json",
            "block_ips": ["172.31.2.1", "172.31.3.2"],  # middleware and PC tunnel addresses
            "ipsec": [
                {"name": "t2", "conf": "/etc/swanctl/conf.d/t2.conf", "ike": "t2", "child": "t2-child",
                 "initiate": True, "cut": True},
                {"name": "t3", "conf": "/etc/swanctl/conf.d/t3.conf", "ike": "t3", "child": "t3-child",
                 "initiate": False, "cut": True},
            ]},
    })
    return c


def unit(mod, desc, root, env_file=None):
    return textwrap.dedent(f"""\
    [Unit]
    Description=Sentinel {desc}
    After=network-online.target sentinel-xfrm.service strongswan.service
    Wants=network-online.target
    StartLimitIntervalSec=0
    [Service]
    Environment=SENTINEL_CONFIG=/etc/sentinel/sentinel.json PYTHONPATH=/opt/sentinel PYTHONUNBUFFERED=1
    {"EnvironmentFile=" + env_file if env_file else ""}
    ExecStart=/usr/bin/python3 -m sentinel.{mod}
    Restart=always
    RestartSec=2
    User={"root" if root else "sentinel"}
    {"StateDirectory=sentinel" if mod == "controller" else ""}
    [Install]
    WantedBy=multi-user.target
    """).replace("\n\n", "\n")


TUN = {  # what each server's tunnel files look like (used only by the restore scripts, kept on the laptop)
    "middleware": [("t2", "203.0.113.20", None, "gateway.t2", "proxy.t2", "172.31.2.1", "172.31.2.2", 2)],
    "proxy": [("t2", "198.51.100.30", "203.0.113.20", "proxy.t2", "gateway.t2", "172.31.2.2", "172.31.2.1", 2),
              ("t3", "198.51.100.30", None, "proxy.t3", "backend.t3", "172.31.3.1", "172.31.3.2", 3)],
    "pc": [("t3", "198.51.100.40", "198.51.100.30", "backend.t3", "proxy.t3", "172.31.3.2", "172.31.3.1", 3)],
}
IDS = {"t2": ("gateway.t2", "proxy.t2"), "t3": ("backend.t3", "proxy.t3")}


def conf(t, local, remote, lid, rid, lts, rts, if_id):
    dial = remote is not None
    ports = "    remote_port = 443\n    local_port = 443\n    keyingtries = 0\n" if dial else ""
    act = ("start", "restart", "start") if dial else ("none", "clear", "none")
    a, b = IDS[t]
    return (f"connections {{\n  {t} {{\n    version = 2\n    local_addrs = {local}\n"
            f"    remote_addrs = {remote if dial else '%any'}\n{ports}    encap = yes\n"
            f"    proposals = aes256gcm16-prfsha384-ecp384\n    dpd_delay = 30s\n"
            f"    local {{\n      auth = psk\n      id = {lid}\n    }}\n"
            f"    remote {{\n      auth = psk\n      id = {rid}\n    }}\n"
            f"    children {{\n      {t}-child {{\n        local_ts = {lts}/32\n        remote_ts = {rts}/32\n"
            f"        if_id_in = {if_id}\n        if_id_out = {if_id}\n        esp_proposals = aes256gcm16-ecp384\n"
            f"        start_action = {act[0]}\n        dpd_action = {act[1]}\n        close_action = {act[2]}\n"
            f"      }}\n    }}\n  }}\n}}\nsecrets {{\n  ike-{t} {{\n    id-a = {a}\n    id-b = {b}\n"
            f"    secret = 0x$K\n  }}\n}}\n")


def restore_scripts():
    """build/uat/restore/<server>-tunnels.sh: rewrites that server's tunnel config after a Detach.
    They contain server IPs, so they live on the laptop only: copy, run, delete (see UAT-SETUP.md)."""
    for node, tuns in TUN.items():
        body = ["#!/bin/bash", f"# Restore the IPsec tunnel config on the {node} after a Detach. Asks for each key.",
                "set -e", "umask 077"]
        for t in tuns:
            v = t[0].upper() + "_KEY"
            body += [f'K="${{{v}:-}}"; [ -n "$K" ] || {{ read -rsp "{t[0].upper()} key (64 hex, no 0x): " K; echo; }}',
                     '[[ "$K" =~ ^[0-9a-fA-F]{64}$ ]] || { echo "not a 64-hex key"; exit 1; }',
                     f"cat > /etc/swanctl/conf.d/{t[0]}.conf <<EOF", conf(*t).rstrip("\n"), "EOF", "unset K"]
        body += ["swanctl --load-all >/dev/null 2>&1 && echo \"$(hostname): tunnel config restored and loaded\""]
        for t in tuns:  # the dialling side dials now (strongSwan does not retry after the peer refused it)
            if t[2] is not None:
                body += [f"swanctl --list-sas --ike {t[0]} 2>/dev/null | grep -q ESTABLISHED "
                         f"|| swanctl --initiate --child {t[0]}-child --timeout 20 >/dev/null 2>&1; "
                         f"swanctl --list-sas --ike {t[0]} 2>/dev/null | grep -q ESTABLISHED && echo \"$(hostname): {t[0]} up\" "
                         f"|| echo \"$(hostname): {t[0]} not up yet (the other side may not be restored yet)\""]
        body += [
                 '[ -f "$0" ] && shred -u "$0" && echo "this script deleted itself" || true']
        write(os.path.join(OUT, "restore", f"{node}-tunnels.sh"), "\n".join(body) + "\n", 0o700)


def main():
    S = load_secrets()
    src = os.path.join(ROOT, "src", "sentinel")
    for node in SERVERS:
        d = os.path.join(OUT, node)
        shutil.rmtree(d, ignore_errors=True)
        shutil.copytree(src, os.path.join(d, "opt", "sentinel", "sentinel"),
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        write(os.path.join(d, "sentinel.json"), json.dumps(config(node, S), indent=2) + "\n", 0o600)
        units = {"sentinel-ids.service": unit("ids_agent", "IDS agent (Suricata + tunnel scan detector)", True)}
        if node != "frontend":
            units["sentinel-isolation.service"] = unit("isolation_agent", "kill-switch agent", True)
        if node == "proxy":
            units["sentinel-controller.service"] = unit("controller", "controller", False)
            units["sentinel-telegram.service"] = unit("telegram_relay", "Telegram relay", False,
                                                      "/etc/sentinel/telegram.env")
        for name, text in units.items():
            write(os.path.join(d, "systemd", name), text)
    restore_scripts()
    # admin token for sentinelctl-style calls from the proxy itself (resolve / release), root only
    write(os.path.join(OUT, "proxy", "admin.env"), f"SENTINEL_ADMIN_TOKEN={S['admin_token']}\n", 0o600)
    print("built", OUT, "for:", ", ".join(SERVERS))


if __name__ == "__main__":
    main()
