"""Host IDS agent (runs as root on every server).
Detectors:
  * port-scan / host sweep: raw AF_PACKET sniffer counting distinct SYN targets per source
  * Suricata eve.json alerts (if Suricata is installed)
  * SSH brute force from the auth log
Everything is reported to the controller via signed alerts."""
import collections, json, os, re, socket, struct, threading, time
from .alerts import emit
from .common import config, log

L = log("ids")


def sniff(ifaces, allow, window, threshold):
    # SOCK_DGRAM: packets start at the IP header on every card, including the tunnel cards (ipsec-tN), which
    # have no Ethernet header. So attacks arriving THROUGH a tunnel (one server attacking its neighbour) are seen.
    s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.ntohs(0x0003))
    seen = collections.defaultdict(dict)  # src -> {(dst,port): ts}
    L.info("sniffer on %s", ifaces or "all interfaces")
    while True:
        pkt, addr = s.recvfrom(65535)
        if addr[0] == "lo" or (ifaces and addr[0] not in ifaces) or addr[2] == socket.PACKET_OUTGOING:
            continue  # loopback is the host talking to itself (e.g. DNS stub 127.0.0.53), never an attacker
        if addr[1] != 0x0800 or len(pkt) < 20 or pkt[0] >> 4 != 4:  # IPv4 only
            continue
        ihl = (pkt[0] & 0x0F) * 4
        proto = pkt[9]
        src, dst = socket.inet_ntoa(pkt[12:16]), socket.inet_ntoa(pkt[16:20])
        if src in allow or src.startswith("127."):
            continue
        t = ihl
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
                                                  c.get("scan_window", 5), c.get("scan_threshold", 8)), daemon=True),
            threading.Thread(target=suricata, args=(c.get("suricata_eve", "/var/log/suricata/eve.json"),
                                                     set(c.get("suricata_ignore_categories", ["Generic Protocol Command Decode"])),
                                                     c.get("suricata_open_ports")), daemon=True),
            threading.Thread(target=sshlog, args=(c.get("auth_log", "/var/log/auth.log"),), daemon=True)]
    if c.get("ban_every"):
        jobs.append(threading.Thread(target=banner, args=(c["ban_every"], c.get("ban_jail", "recidive")), daemon=True))
    for j in jobs:
        j.start()
    L.info("IDS agent running on node %s", config().get("node"))
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
