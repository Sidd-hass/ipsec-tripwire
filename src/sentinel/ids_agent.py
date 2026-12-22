"""Host IDS agent (runs as root on every server).
Detectors:
  * port-scan / host sweep: raw AF_PACKET sniffer counting distinct SYN targets per source
  * Suricata eve.json alerts (if Suricata is installed)
  * SSH brute force from the auth log
  * this server scanning others (outbound scan) and direct scans of a core server's public card
  * host watch (hostwatch.py): logins, file changes, malware / miners, reverse shells, odd outbound traffic
Everything is reported to the controller via signed alerts."""
import collections, json, os, re, socket, struct, threading, time
from .alerts import emit
from .common import config, log

L = log("ids")


def default_iface():
    """The card with the default route = the public card (read at run time, never assumed)."""
    try:
        for line in open("/proc/net/route").read().splitlines()[1:]:
            x = line.split()
            if x[1] == "00000000":
                return x[0]
    except (OSError, IndexError):
        pass
    return None


class Targets:
    """Distinct targets per key inside a sliding time window."""

    def __init__(self, window):
        self.w, self.d, self.pruned = window, collections.defaultdict(dict), time.time()

    def add(self, key, target, now):
        d = self.d[key]
        d[target] = now
        for k in [k for k, ts in d.items() if now - ts > self.w]:
            del d[k]
        if now - self.pruned > 60:  # forget sources that went quiet (the internet sends a lot of one-off noise)
            self.pruned = now
            for k in [k for k, v in self.d.items() if not v or now - max(v.values()) > self.w]:
                del self.d[k]
        return d


def sniff(ifaces, allow, window, threshold, out_scan=None, core_scan=None):
    """ifaces: tunnel cards, every inbound scan there is an attack from a neighbour (lateral movement).
    out_scan: {"window", "threshold"}: THIS server scanning others (someone inside looking for the next host).
    core_scan: {"iface": "auto"|name, "window", "threshold"}: scans of a server that should be invisible on the
    internet (proxy, PC) arriving on its public card."""
    # SOCK_DGRAM: packets start at the IP header on every card, including the tunnel cards (ipsec-tN), which
    # have no Ethernet header. So attacks arriving THROUGH a tunnel (one server attacking its neighbour) are seen.
    s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.ntohs(0x0003))
    seen = collections.defaultdict(dict)  # src -> {(dst,port): ts}
    me = config().get("node", socket.gethostname())
    out_t = Targets(out_scan["window"]) if out_scan else None
    pub = None
    if core_scan:
        pub = core_scan.get("iface", "auto")
        pub = default_iface() if pub == "auto" else pub
        core_t, core_once = Targets(core_scan.get("window", 60)), {}
        L.info("watching the public card %s for direct scans of this server", pub)
    L.info("sniffer on %s", ifaces or "all interfaces")
    while True:
        pkt, addr = s.recvfrom(65535)
        if addr[0] == "lo" or addr[1] != 0x0800 or len(pkt) < 20 or pkt[0] >> 4 != 4:
            continue  # loopback is the host talking to itself (e.g. DNS stub 127.0.0.53), never an attacker; IPv4 only
        ihl = (pkt[0] & 0x0F) * 4
        proto = pkt[9]
        src, dst = socket.inet_ntoa(pkt[12:16]), socket.inet_ntoa(pkt[16:20])
        t, now = ihl, time.time()
        if addr[2] == socket.PACKET_OUTGOING:
            if not out_t or dst.startswith("127."):
                continue
            target = None
            if proto == 6 and len(pkt) >= t + 14:
                flags = pkt[t + 13]
                if flags & 0x02 and not flags & 0x10:  # a new connection attempt (SYN)
                    target = (dst, struct.unpack("!H", pkt[t + 2:t + 4])[0])
            elif proto == 17 and len(pkt) >= t + 4:
                dport = struct.unpack("!H", pkt[t + 2:t + 4])[0]
                if dport not in (53, 123, 5353):
                    target = (dst, "u%d" % dport)
            elif proto == 1 and len(pkt) > t and pkt[t] == 8:  # ping sweep
                target = (dst, "ping")
            if target:
                d = out_t.add("me", target, now)
                if len(d) >= out_scan["threshold"]:
                    hosts = sorted({str(k[0]) for k in d})
                    emit("outbound-scan", "critical", f"{me} itself",
                         f"{me} itself is scanning: {len(d)} targets in {out_scan['window']}s "
                         f"({len(hosts)} hosts, e.g. {', '.join(hosts[:5])}). Someone inside is looking for the next server.",
                         key="outscan")
            continue
        if src in allow or src.startswith("127."):
            continue
        if pub and addr[0] == pub and addr[0] not in ifaces:  # direct hit on the core's public card
            if proto == 6 and len(pkt) >= t + 14:
                flags = pkt[t + 13]
                if not (flags & 0x02) or (flags & 0x10):
                    continue
                target = struct.unpack("!H", pkt[t + 2:t + 4])[0]
            elif proto == 17 and len(pkt) >= t + 4:
                sport, dport = struct.unpack("!HH", pkt[t:t + 4])
                # replies to our own lookups (DNS 53, NTP 123, QUIC 443 ...) arrive on random high ports: not a scan.
                # A UDP scan probes well-known ports (< 1024).
                if sport in (53, 123, 443, 853, 5353) or dport >= 1024:
                    continue
                target = "u%d" % dport
            else:
                continue
            d = core_t.add(src, target, now)
            if len(d) >= core_scan.get("threshold", 12) and now - core_once.get(src, 0) > 3600:
                core_once[src] = now
                emit("core-scan", "high", src, f"scanned {me} directly on its public address: "
                                               f"{len(d)} ports in {core_scan.get('window', 60)}s "
                                               f"({','.join(sorted(map(str, d))[:15])})")
            continue
        if ifaces and addr[0] not in ifaces:
            continue
        if proto == 1 and len(pkt) >= t + 8:  # host-discovery probes = first packets of a scan
            itype, plen = pkt[t], struct.unpack("!H", pkt[2:4])[0] - ihl - 8
            if itype in (13, 17):
                emit("recon-probe", "high", src, f"ICMP {'timestamp' if itype == 13 else 'address-mask'} request -> {dst}")
            elif itype == 8 and plen == 0:
                emit("recon-probe", "high", src, f"empty-payload ICMP echo (scanner ping) -> {dst}")
            continue
        if proto == 6 and len(pkt) >= t + 14:
            dport, flags = struct.unpack("!H", pkt[t + 2:t + 4])[0], pkt[t + 13]
            if not (flags & 0x02) or (flags & 0x10):  # only SYN without ACK
                if flags & 0x3F in (0x00, 0x01, 0x29):  # NULL / FIN / XMAS scans
                    emit("stealth-scan", "high", src, f"tcp flags=0x{flags:02x} -> {dst}:{dport}")
                continue
            key = (dst, dport)
        elif proto == 17 and len(pkt) >= t + 4:
            key = (dst, "u%d" % struct.unpack("!H", pkt[t + 2:t + 4])[0])
        else:
            continue
        now, d = time.time(), seen[src]
        d[key] = now
        for k in [k for k, ts in d.items() if now - ts > window]:
            del d[k]
        if len(d) >= threshold:
            ports = sorted({str(k[1]) for k in d})[:15]
            emit("port-scan", "high", src, f"{len(d)} targets in {window}s: {','.join(ports)}")


def follow(path):
    while not os.path.exists(path):
        time.sleep(2)
    f = open(path, errors="replace")
    f.seek(0, 2)
    while True:
        line = f.readline()
        if not line:
            time.sleep(0.2)
            if os.stat(path).st_ino != os.fstat(f.fileno()).st_ino:  # rotated
                f = open(path, errors="replace")
            continue
        yield line


def suricata(path, ignore, ports=None):
    """ports: the server's ports that are actually open to the internet. Suricata sees packets BEFORE the firewall,
    so a probe to a closed port (dropped by the firewall, nothing listening) would still raise an alert; those are
    not attacks on anything and are not forwarded. None/empty = forward everything."""
    sev = {1: "high", 2: "medium", 3: "low"}
    ports = set(ports or [])
    for line in follow(path):
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if e.get("event_type") == "alert":
            a = e["alert"]
            if a.get("category") in ignore:  # engine decode noise, not an attack
                continue
            if ports and e.get("dest_port") not in ports and e.get("src_port") not in ports:
                continue  # probe to a closed port: blocked by the firewall before it reached anything
            emit("suricata:" + a.get("category", "alert"), sev.get(a.get("severity"), "medium"),
                 e.get("src_ip", "?"), a.get("signature", ""),
                 extra={"proto": e.get("proto"), "dport": e.get("dest_port"),
                        "app": bool(e.get("app_proto") or e.get("http") or e.get("tls")),
                        # inbound = someone connected TO one of our open services (not a reply from a site we called)
                        "inbound": bool(ports) and e.get("dest_port") in ports})


def sshlog(path, window=60, threshold=5):
    rx = re.compile(r"(Failed password|Invalid user).* from (\d+\.\d+\.\d+\.\d+)")
    hits = collections.defaultdict(collections.deque)
    for line in follow(path):
        m = rx.search(line)
        if not m:
            continue
        ip, now = m.group(2), time.time()
        dq = hits[ip]
        dq.append(now)
        while dq and now - dq[0] > window:
            dq.popleft()
        if len(dq) >= threshold:
            emit("ssh-bruteforce", "high", ip, f"{len(dq)} failed logins in {window}s")


def banner(every, jail):
    """Apply the controller's ban list on this server with fail2ban (all ports), and report what was applied."""
    import subprocess
    from .common import post_signed
    cc = config()["controller"]
    url, node = f"http://{cc['host']}:{cc['port']}/api/bans", config().get("node")
    done, report = set(), []
    while True:
        try:
            r = post_signed(url, {"node": node, "applied": report}, timeout=3)
            report = []
            for ip in r.get("bans", []):
                if ip in done:
                    continue
                ok = subprocess.run(["fail2ban-client", "set", jail, "banip", ip], capture_output=True).returncode == 0
                if ok:
                    done.add(ip)
                    report.append(ip)
                    L.warning("BANNED %s (ordered by the controller, jail %s)", ip, jail)
        except Exception as e:
            L.debug("ban list fetch failed: %s", e)
        time.sleep(every)


def main():
    c = config()["ids"]
    allow = set(c.get("allowlist", []))
    jobs = [threading.Thread(target=sniff, args=(c.get("interfaces", []), allow,
                                                  c.get("scan_window", 5), c.get("scan_threshold", 8),
                                                  c.get("outbound_scan"), c.get("core_scan")), daemon=True),
            threading.Thread(target=suricata, args=(c.get("suricata_eve", "/var/log/suricata/eve.json"),
                                                     set(c.get("suricata_ignore_categories", ["Generic Protocol Command Decode"])),
                                                     c.get("suricata_open_ports")), daemon=True),
            threading.Thread(target=sshlog, args=(c.get("auth_log", "/var/log/auth.log"),), daemon=True)]
    if c.get("hostwatch") is not None:
        from . import hostwatch
        hostwatch.start()
    if c.get("ban_every"):
        jobs.append(threading.Thread(target=banner, args=(c["ban_every"], c.get("ban_jail", "recidive")), daemon=True))
    for j in jobs:
        j.start()
    L.info("IDS agent running on node %s", config().get("node"))
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
