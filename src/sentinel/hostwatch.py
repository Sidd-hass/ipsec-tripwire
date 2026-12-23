"""Host watch: what happens INSIDE a server (runs inside the IDS agent, as root).

The network sensors (Suricata, the scan detector) see attacks coming in. This module is for the case where someone
is already inside a server (stolen password, stolen key, a hole in some software):
  * logins     : a successful SSH login with a password or with a key that is not an admin key
                 (admin logins can be sent as a plain notice); new users, password changes
  * files      : accounts, SSH keys, sudoers, cron, systemd units, ld.so.preload, the Sentinel code/config itself
                 (high = incident); nginx / fail2ban / firewall / Suricata configs (notice only, so your own
                 edits don't open incidents); new executables dropped in /tmp, /var/tmp, /dev/shm
  * processes  : crypto miners (name / command line / sustained CPU), reverse shells (a shell whose input or output
                 is a TCP connection), programs run from /tmp or from memory, shells started by the web server,
                 hacking / scanning / tunnelling tools, "curl | sh" style commands
  * network    : a program talking out that never did before (learned for the first minutes, then each new
                 program+destination is reported once), connections to mining / backdoor ports, a new listening
                 port (bind shell / backdoor), large uploads to one address (data theft)
  * heartbeat  : tells the controller every 30 s "I'm alive, Suricata and fail2ban are running", so a stopped
                 sensor is noticed
Every finding is reported once (not every scan). Nothing here changes the server: read-only checks."""
import collections, glob, hashlib, ipaddress, json, os, pwd, re, socket, struct, subprocess, threading, time
from .alerts import emit, notice
from .common import config, log, post_signed

L = log("hostwatch")
ME = os.getpid()


def node():
    return config().get("node", socket.gethostname())


def C():
    return config()["ids"].get("hostwatch", {})


def here():
    return f"{node()} itself"  # the "source" of a finding that has no remote address


# ---------------- helpers ----------------
def pinfo(pid):
    p = f"/proc/{pid}"
    try:
        cmd = open(p + "/cmdline", "rb").read().replace(b"\0", b" ").decode(errors="replace").strip()
        comm = open(p + "/comm").read().strip()
        st = open(p + "/status").read()
        uid = int(re.search(r"^Uid:\s+(\d+)", st, re.M).group(1))
        ppid = int(re.search(r"^PPid:\s+(\d+)", st, re.M).group(1))
    except (OSError, AttributeError, ValueError):
        return None
    try:
        exe = os.readlink(p + "/exe")
    except OSError:
        exe = ""
    try:
        pcomm = open(f"/proc/{ppid}/comm").read().strip()
    except OSError:
        pcomm = ""
    try:
        user = pwd.getpwuid(uid).pw_name
    except KeyError:
        user = str(uid)
    return {"pid": pid, "ppid": ppid, "comm": comm, "pcomm": pcomm, "exe": exe, "cmd": cmd[:400], "user": user}


def who(p):
    return f"{p['comm']} (pid {p['pid']}, user {p['user']}, {p['exe'] or '?'}): {p['cmd'][:160]}"


def ip_hex(h, v6):
    b = bytes.fromhex(h)
    if not v6:
        return socket.inet_ntop(socket.AF_INET, b[::-1])
    ip = socket.inet_ntop(socket.AF_INET6, b"".join(b[i:i + 4][::-1] for i in range(0, 16, 4)))
    return ip[7:] if ip.startswith("::ffff:") else ip


ESTABLISHED, SYN_SENT, LISTEN = 1, 2, 10


def tcp_table():
    """[(state, local_ip, local_port, remote_ip, remote_port, inode)] from /proc/net/tcp and tcp6."""
    out = []
    for f, v6 in (("/proc/net/tcp", False), ("/proc/net/tcp6", True)):
        try:
            lines = open(f).read().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            x = line.split()
            try:
                (la, lp), (ra, rp) = x[1].split(":"), x[2].split(":")
                out.append((int(x[3], 16), ip_hex(la, v6), int(lp, 16), ip_hex(ra, v6), int(rp, 16), int(x[9])))
            except (ValueError, IndexError):
                continue
    return out


def socket_owners():
    """socket inode -> pid"""
    own = {}
    for fd in glob.glob("/proc/[0-9]*/fd/*"):
        try:
            t = os.readlink(fd)
        except OSError:
            continue
        if t.startswith("socket:["):
            own.setdefault(int(t[8:-1]), int(fd.split("/")[2]))
    return own


def where(ip, internal):
    if any(ip.startswith(n) for n in internal):
        return "internal"
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "other"
    if a.is_loopback:
        return "loopback"
    if a.is_unspecified:
        return "any"  # 0.0.0.0 / :: = listening on every address
    if a.is_private or a.is_link_local:
        return "private"
    return "public"


def follow(path):
    while not os.path.exists(path):
        time.sleep(5)
    f = open(path, errors="replace")
    f.seek(0, 2)
    while True:
        line = f.readline()
        if not line:
            time.sleep(0.5)
            try:
                if os.stat(path).st_ino != os.fstat(f.fileno()).st_ino:  # rotated
                    f = open(path, errors="replace")
            except OSError:
                pass
            continue
        yield line


class Once:
    """Report each finding only once (or again after `again` seconds)."""

    def __init__(self, again=None):
        self.seen, self.again, self.lock = {}, again, threading.Lock()

    def first(self, key):
        now = time.time()
        with self.lock:
            t = self.seen.get(key)
            if t is not None and (self.again is None or now - t < self.again):
                return False
            self.seen[key] = now
            if len(self.seen) > 20000:
                self.seen.clear()
            return True


ONCE = Once()


def alert(kind, severity, src, detail, key):
    if ONCE.first((kind, key)):
        L.warning("%s %s %s", kind, severity, detail[:200])
        emit(kind, severity, src, detail, key=key)


# ---------------- logins and account changes ----------------
ACCEPTED = re.compile(r"sshd(?:-session)?\[\d+\]: Accepted (\S+) for (\S+) from (\S+) port \d+(?: \w+)?(?:: (\S+) (\S+))?")
ACCOUNT = re.compile(r"(useradd|groupadd|usermod|userdel|chpasswd|passwd)\[\d+\]: (.*)")


LOGIN_TAGS = ["sshd", "sshd-session", "useradd", "usermod", "userdel", "groupadd", "passwd", "chpasswd"]


def follow_journal():
    """Servers without rsyslog (no /var/log/auth.log) keep these messages only in the systemd journal."""
    cmd = ["journalctl", "-f", "-n", "0", "-o", "short-iso", "--no-pager"]
    for t in LOGIN_TAGS:
        cmd += ["-t", t]
    while True:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, errors="replace")
        for line in p.stdout:
            yield line
        p.wait()
        L.warning("journalctl stopped (%s); restarting it", p.returncode)
        time.sleep(5)


def login_lines(path):
    if os.path.exists(path):
        L.info("logins: reading %s", path)
        return follow(path)
    L.info("logins: %s does not exist, reading the systemd journal instead", path)
    return follow_journal()


def logins():
    c = C()
    keys, ips = set(c.get("admin_keys", [])), set(c.get("admin_ips", []))
    for line in login_lines(c.get("login_log", "/var/log/auth.log")):
        m = ACCEPTED.search(line)
        if m:
            method, user, ip, ktype, fp = m.groups()
            if method == "publickey" and fp in keys:
                if c.get("notify_admin_logins"):
                    notice("ssh_login", user=user, src=ip, how="admin key")
                continue
            if method != "publickey" and ip in ips:
                notice("ssh_login", user=user, src=ip, how=f"{method} from an admin address (use a key!)")
                continue
            how = f"with a {method}" if method != "publickey" else f"with an UNKNOWN key {ktype} {fp}"
            alert("intrusion-login", "high", ip, f"logged in as {user} {how}", key=line[:60])
            continue
        m = ACCOUNT.search(line)
        if m and re.search(r"new user|new group|add |delete|change|changed|password", m.group(2), re.I):
            alert("account-change", "high", here(), f"{m.group(1)}: {m.group(2)[:200]}", key=line[:80])


# ---------------- files ----------------
HIGH_FILES = ["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d/*",
              "/root/.ssh/authorized_keys*", "/home/*/.ssh/authorized_keys*", "/etc/ssh/sshd_config",
              "/etc/ssh/sshd_config.d/*", "/etc/crontab", "/etc/cron.d/*", "/etc/cron.hourly/*", "/etc/cron.daily/*",
              "/var/spool/cron/crontabs/*", "/etc/systemd/system/*.service", "/etc/systemd/system/*.timer",
              "/etc/systemd/system/*.wants/*", "/etc/ld.so.preload", "/etc/rc.local", "/etc/profile",
              "/etc/profile.d/*", "/etc/bash.bashrc", "/root/.bashrc", "/root/.profile", "/etc/pam.d/*",
              "/opt/sentinel/sentinel/*.py", "/etc/sentinel/*"]
NOTICE_FILES = ["/etc/nginx/*.conf", "/etc/nginx/conf.d/*", "/etc/nginx/sites-enabled/*", "/etc/nginx/snippets/*",
                "/etc/nginx/*.inc", "/etc/fail2ban/jail.local", "/etc/fail2ban/jail.d/*", "/etc/iptables/*",
                "/etc/suricata/suricata.yaml"]
DROP_DIRS = ["/tmp", "/var/tmp", "/dev/shm"]


def fingerprint(path):
    try:
        st = os.stat(path)
        h = hashlib.sha256(open(path, "rb").read()).hexdigest() if os.path.isfile(path) else "dir"
        return [h, st.st_mode & 0o7777, st.st_uid]
    except OSError:
        return None


def users():
    try:
        return sorted(l.split(":")[0] for l in open("/etc/passwd") if ":" in l)
    except OSError:
        return []


def dropped():
    """Executable files (ELF or +x) in the temp folders: malware usually lands there."""
    found = {}
    for d in DROP_DIRS:
        for root, dirs, files in os.walk(d):
            if root.count("/") - d.count("/") > 2:
                dirs[:] = []
                continue
            for f in files:
                p = os.path.join(root, f)
                try:
                    st = os.lstat(p)
                    if not os.path.isfile(p) or os.path.islink(p) or st.st_size > 200_000_000:
                        continue
                    with open(p, "rb") as fh:
                        elf = fh.read(4) == b"\x7fELF"
                    if elf or st.st_mode & 0o111:
                        found[p] = elf
                except OSError:
                    continue
    return found


def lockdown_links():
    """Enable/disable links of the services the database lockdown manages (lockdown.py): Detach disables them and
    the admin-key unlock enables them again, so their links in /etc/systemd/system/*.wants/ come and go on purpose.
    They are not watched (the lockdown reports its own actions to Telegram)."""
    svcs = (config().get("isolation_agent", {}).get("lockdown") or {}).get("services", [])
    return {s if "." in s else s + ".service" for s in svcs}


def files():
    c = C()
    state_f = c.get("files_state", "/var/lib/sentinel/hostwatch-files.json")
    every = c.get("files_every", 20)
    high = HIGH_FILES + c.get("extra_high_files", [])
    note = NOTICE_FILES + c.get("extra_notice_files", [])

    skip = lockdown_links()

    def snap():
        out = {}
        for g, lvl in [(g, "high") for g in high] + [(g, "notice") for g in note]:
            for p in glob.glob(g):
                if skip and ".wants/" in p and os.path.basename(p) in skip:
                    continue  # toggled by the database lockdown on purpose
                fp = fingerprint(p)
                if fp:
                    out[p] = fp + [lvl]
        return out

    try:
        old = json.load(open(state_f))
        L.info("file baseline loaded (%d files); changes made while the agent was stopped are reported now", len(old["files"]))
    except (OSError, ValueError, KeyError):
        old = {"files": snap(), "users": users(), "drops": sorted(dropped())}
        L.info("file baseline created (%d files)", len(old["files"]))
    if skip:  # a baseline saved before this exemption still lists the lockdown links: drop them, don't report them
        old["files"] = {p: v for p, v in old["files"].items()
                        if not (".wants/" in p and os.path.basename(p) in skip)}
    while True:
        cur = snap()
        changes = []
        for p in sorted(set(old["files"]) | set(cur)):
            a, b = old["files"].get(p), cur.get(p)
            if a and b and a[:3] == b[:3]:
                continue
            lvl = (b or a)[3]
            what = "created" if not a else "deleted" if not b else \
                "changed" if a[0] != b[0] else "permissions/owner changed"
            changes.append((lvl, p, what))
        u_old, u_new = set(old.get("users", [])), set(users())
        for lvl, p, what in changes:
            extra = ""
            if p == "/etc/passwd" and u_new != u_old:
                extra = f" (accounts added: {', '.join(sorted(u_new - u_old)) or '-'}; removed: {', '.join(sorted(u_old - u_new)) or '-'})"
            if lvl == "high":
                alert("file-change", "high", here(), f"{p} {what}{extra}", key=f"{p}:{(cur.get(p) or ['gone'])[0]}")
            else:
                notice("config_changed", path=p, change=what)
        d_old, d_new = set(old.get("drops", [])), dropped()
        for p in sorted(set(d_new) - d_old):
            alert("malware", "high", here(), f"new {'program (ELF binary)' if d_new[p] else 'executable file'} "
                                             f"dropped in a temp folder: {p}", key="drop:" + p)
        old = {"files": cur, "users": sorted(u_new), "drops": sorted(d_new)}
        try:
            os.makedirs(os.path.dirname(state_f), exist_ok=True)  # the frontend has no /var/lib/sentinel
            tmp = state_f + ".tmp"
            with open(tmp, "w") as f:
                json.dump(old, f)
            os.replace(tmp, state_f)
        except OSError as e:
            L.warning("could not save file baseline: %s", e)
        time.sleep(every)


# ---------------- processes ----------------
MINER = re.compile(r"xmrig|xmr-stak|minerd|cpuminer|cgminer|bfgminer|ethminer|nbminer|lolminer|t-rex|nanominer|"
                   r"kdevtmpfsi|kinsing|stratum\+(tcp|ssl|tls)|--donate-level|--coin[ =]|cryptonight|randomx|"
                   r"nicehash|c3pool|supportxmr|moneroocean|hashvault|nanopool|2miners|f2pool|unmineable", re.I)
BADCMD = re.compile(r"/dev/(tcp|udp)/|\bnc(at)?\b[^|;]*\s-[a-z]*[ec]\b|\bsocat\b[^|;]*(exec|system):|"
                    r"\b(ba|da|z)?sh -i\b|pty\.spawn|\b(curl|wget)\b[^|;]*\|\s*(sudo\s+)?(ba|da|z)?sh\b|"
                    r"base64 +(-d|--decode)[^|;]*\|\s*(ba|da)?sh|chmod +[0-7+]*x +/(tmp|dev/shm|var/tmp)/|"
                    r"\bpython[0-9.]*\s+-c\s+.*socket|\bperl\s+-e\s+.*socket|\bmkfifo\s+/tmp/", re.I)
TOOLS = re.compile(r"^(nmap|masscan|zmap|rustscan|naabu|fscan|hydra|medusa|ncrack|chisel|frpc|ngrok|gs-netcat|"
                   r"gsocket|linpeas.*|pspy.*|sliver.*|meterpreter|proxychains.*|iox|ligolo.*|nps|npc)$", re.I)
SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "ash", "busybox", "python", "python2", "python3", "perl", "php",
          "ruby", "lua", "nc", "ncat", "netcat", "socat", "node"}
TEMP = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/", "/run/user/")


def tcp_inodes():
    return {r[5] for r in tcp_table() if r[0] in (ESTABLISHED, SYN_SENT) and r[5]}


def check_process(pid, tcp=None):
    if pid == ME:
        return
    p = pinfo(pid)
    if not p or not p["cmd"]:
        return  # kernel thread or already gone
    c, k = C(), f"{pid}:{p['exe']}"
    text = " ".join((p["comm"], p["exe"], p["cmd"]))
    if MINER.search(text):
        return alert("crypto-miner", "critical", here(), "crypto-miner running: " + who(p), key="miner:" + k)
    if p["exe"].startswith(TEMP) or "memfd:" in p["exe"] or (p["exe"].endswith(" (deleted)") and p["exe"].startswith(TEMP)):
        return alert("malware", "high", here(), "program running from a temp folder or from memory: " + who(p),
                     key="tmpexe:" + k)
    if p["comm"] in SHELLS or p["comm"].startswith("python"):
        tcp = tcp if tcp is not None else tcp_inodes()
        for fd in ("0", "1", "2"):
            try:
                t = os.readlink(f"/proc/{pid}/fd/{fd}")
            except OSError:
                continue
            if t.startswith("socket:[") and int(t[8:-1]) in tcp:
                return alert("reverse-shell", "critical", here(),
                             "a shell is wired to a network connection (remote control of this server): " + who(p),
                             key="rshell:" + k)
    if BADCMD.search(p["cmd"]):
        return alert("process-anomaly", "high", here(), "hacker-style command: " + who(p), key="cmd:" + k)
    if TOOLS.match(p["comm"]) or TOOLS.match(os.path.basename(p["exe"])):
        return alert("hack-tool", "high", here(), "scanning / tunnelling tool started: " + who(p), key="tool:" + k)
    web = set(c.get("web_users", ["www-data", "nginx"]))
    if p["pcomm"] in ("nginx", "apache2", "httpd", "php-fpm") and p["comm"] not in ("nginx", "apache2", "httpd", "php-fpm"):
        return alert("process-anomaly", "high", here(), f"the web server started a program: {who(p)}", key="web:" + k)
    if p["user"] in web and p["comm"] not in set(c.get("web_user_programs", ["nginx", "php-fpm", "apache2"])):
        return alert("process-anomaly", "high", here(), f"unexpected program under the web user: {who(p)}",
                     key="webuser:" + k)


def exec_events(cb):
    """Real-time 'a program was started' events from the kernel (proc connector). Falls back to polling only."""
    try:
        s = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, 11)  # NETLINK_CONNECTOR
        s.bind((0, 1))  # CN_IDX_PROC
        body = struct.pack("=IIIIHH", 1, 1, 0, 0, 4, 0) + struct.pack("=I", 1)  # cn_msg + PROC_CN_MCAST_LISTEN
        s.send(struct.pack("=IHHII", 16 + len(body), 3, 0, 0, 0) + body)
    except OSError as e:
        L.warning("kernel exec events unavailable (%s): process checks poll every few seconds instead", e)
        return
    L.info("watching every program start in real time")
    while True:
        try:
            data = s.recv(65536)
            off = 16 + 20  # nlmsghdr + cn_msg
            what = struct.unpack_from("=I", data, off)[0]
            if what == 2:  # PROC_EVENT_EXEC: data after what(4) cpu(4) timestamp(8) = pid, tgid
                cb(struct.unpack_from("=II", data, off + 16)[1])
        except Exception as e:
            L.debug("exec event error: %s", e)
            time.sleep(0.1)


def processes():
    c = C()
    every = c.get("process_every", 3)
    cpu_pct, cpu_min = c.get("cpu_percent", 90), c.get("cpu_minutes", 5)
    cpu_allow = set(c.get("cpu_allow", []))
    hz = os.sysconf("SC_CLK_TCK")
    seen, cpu, last_cpu_t = set(), {}, 0
    threading.Thread(target=exec_events, args=(lambda pid: check_process(pid),), daemon=True).start()
    while True:
        pids = {int(d) for d in os.listdir("/proc") if d.isdigit()}
        new = pids - seen
        if new:
            tcp = tcp_inodes()
            for pid in new:
                check_process(pid, tcp)
        seen = pids
        now = time.time()
        if now - last_cpu_t >= 60:  # sustained CPU: miners that hide their name
            dt, last_cpu_t = now - last_cpu_t if last_cpu_t else None, now
            for pid in pids:
                try:
                    x = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
                    ticks = int(x[11]) + int(x[12])
                except (OSError, IndexError, ValueError):
                    continue
                prev = cpu.get(pid)
                if prev and dt:
                    pct = (ticks - prev[0]) / hz / dt * 100
                    hot = prev[1] + 1 if pct >= cpu_pct else 0
                    cpu[pid] = (ticks, hot)
                    if hot >= cpu_min:
                        p = pinfo(pid)
                        if p and p["comm"] not in cpu_allow and os.path.basename(p["exe"]) not in cpu_allow:
                            alert("crypto-miner", "high", here(),
                                  f"one program has used {pct:.0f}% CPU for {hot} minutes (typical of a hidden miner): "
                                  + who(p), key=f"cpu:{pid}:{p['exe']}")
                else:
                    cpu[pid] = (ticks, 0)
            for pid in set(cpu) - pids:
                del cpu[pid]
        time.sleep(every)


# ---------------- network ----------------
def ss_bytes():
    """{(local, remote): bytes_acked} for established TCP connections (iproute2 'ss')."""
    try:
        out = subprocess.run(["ss", "-tinH", "state", "established"], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return {}
    res, cur = {}, None
    for line in out.splitlines():
        if not line[:1].isspace():
            x = line.split()
            cur = (x[-2], x[-1]) if len(x) >= 4 else None
        elif cur:
            m = re.search(r"bytes_acked:(\d+)", line)
            if m:
                res[cur] = int(m.group(1))
    return res


def split_hp(s):
    h, _, p = s.rpartition(":")
    h = h.strip("[]").split("%")[0]
    return (h[7:] if h.startswith("::ffff:") else h), int(p) if p.isdigit() else 0


# ---------------- trusted system traffic (never "new outbound connection") ----------------
# Ubuntu's own update jobs (snapd, apt, fwupd, Ubuntu Pro, motd-news) talk to Canonical / mirror servers a few times
# a day. Matched by the program's exact path (an attacker's copy in /tmp does not match) or by the destination being
# one of these update hosts (re-resolved regularly: their addresses change). Only ports 80 / 443 to public addresses.
TRUSTED_PROGRAMS = ["/snap/snapd/*/usr/lib/snapd/snapd", "/usr/lib/snapd/snapd",
                    "/usr/lib/apt/methods/http", "/usr/lib/apt/methods/https",
                    "/usr/libexec/fwupd/fwupd", "/usr/lib/fwupd/fwupd"]
TRUSTED_HOSTS = ["api.snapcraft.io", "search.apps.ubuntu.com", "dashboard.snapcraft.io", "storage.snapcraftcontent.com",
                 "motd.ubuntu.com", "contracts.canonical.com", "esm.ubuntu.com", "security.ubuntu.com",
                 "archive.ubuntu.com", "changelogs.ubuntu.com", "keyserver.ubuntu.com", "entropy.ubuntu.com",
                 "livepatch.canonical.com", "fwupd.org", "cdn.fwupd.org", "api.launchpad.net"]


def apt_hosts():
    """Hostnames of this server's own apt mirrors (sources.list, *.list, deb822 *.sources)."""
    hosts = set()
    for f in ["/etc/apt/sources.list"] + glob.glob("/etc/apt/sources.list.d/*.list") + \
            glob.glob("/etc/apt/sources.list.d/*.sources"):
        try:
            hosts |= set(re.findall(r"https?://([A-Za-z0-9.-]+)", open(f).read()))
        except OSError:
            continue
    return hosts


def resolve_all(hosts):
    ips = set()
    for h in hosts:
        try:
            ips |= {ai[4][0] for ai in socket.getaddrinfo(h, 443, proto=socket.IPPROTO_TCP)}
        except OSError:
            continue
    return ips


class Trusted:
    def __init__(self, c):
        import fnmatch
        self.match = fnmatch.fnmatch
        self.progs = c.get("trusted_programs", TRUSTED_PROGRAMS)
        self.hosts = set(c.get("trusted_hosts", TRUSTED_HOSTS))
        self.ips, self.when = set(), 0.0

    def refresh(self, force=False):
        if force and time.time() - self.when < 60:
            return  # at most once a minute on demand
        if force or time.time() - self.when > 1800:
            self.ips, self.when = resolve_all(self.hosts | apt_hosts()), time.time()

    def ok(self, exe, rip, rp):
        if rp not in (80, 443):
            return False
        if any(self.match(exe, g) for g in self.progs):
            return True
        self.refresh()
        if rip in self.ips:
            return True
        self.refresh(force=True)  # the CDN may have rotated to a new address: look again before alerting
        return rip in self.ips


def network():
    c = C()
    every = c.get("net_every", 5)
    internal = c.get("internal_nets", ["172.31."])
    mining = set(c.get("mining_ports", [3333, 3334, 3357, 4444, 5555, 6666, 7777, 14433, 14444, 45560, 45700]))
    allow_ports = set(c.get("always_allowed_ports", [53, 123]))
    base_f = c.get("baseline_file", "/var/lib/sentinel/hostwatch-baseline.json")
    learn = c.get("learn_seconds", 600)
    exfil_mb, exfil_win = c.get("exfil_mb", 200), c.get("exfil_window_seconds", 600)
    try:
        base = json.load(open(base_f))
        base["out"], base["listen"] = set(base["out"]), set(base["listen"])
        L.info("network baseline loaded: %d outbound, %d listening", len(base["out"]), len(base["listen"]))
    except (OSError, ValueError, KeyError):
        base = {"out": set(), "listen": set(), "learn_until": time.time() + learn}
        L.info("learning normal network use for %d s (only mining ports alert meanwhile)", learn)
    base["out"] |= set(c.get("known_out", []))  # expected chain traffic from the config (independent of learning)
    trusted = Trusted(c)
    sent, sent_last, exfil_once = collections.defaultdict(collections.deque), {}, Once(again=3600)

    def save():
        try:
            os.makedirs(os.path.dirname(base_f), exist_ok=True)
            tmp = base_f + ".tmp"
            with open(tmp, "w") as f:
                json.dump({"out": sorted(base["out"]), "listen": sorted(base["listen"]),
                           "learn_until": base["learn_until"]}, f, indent=1)
            os.replace(tmp, base_f)
        except OSError as e:
            L.warning("could not save network baseline: %s", e)

    while True:
        learning = time.time() < base["learn_until"]
        tbl = tcp_table()
        listening = {r[2] for r in tbl if r[0] == LISTEN}
        owners, changed = None, False
        for st, lip, lp, rip, rp, ino in tbl:
            if st == LISTEN:
                if where(lip, []) == "loopback":
                    continue
                owners = owners if owners is not None else socket_owners()
                p = pinfo(owners.get(ino, -1)) or {"comm": "?", "exe": "?", "pid": "?", "user": "?", "cmd": ""}
                key = f"{p['exe']}|{lp}"
                if key not in base["listen"]:
                    base["listen"].add(key)
                    changed = True
                    if not learning:
                        alert("new-listener", "high", here(), f"new open port {lp} on {lip} (possible backdoor): "
                                                              + who(p), key="listen:" + key)
                continue
            if st not in (ESTABLISHED, SYN_SENT) or lp in listening:
                continue  # only connections THIS server started
            cls = where(rip, internal)
            if cls == "loopback":
                continue
            if cls == "public" and rp in mining:
                owners = owners if owners is not None else socket_owners()
                p = pinfo(owners.get(ino, -1)) or {"comm": "?", "exe": "?", "pid": "?", "user": "?", "cmd": ""}
                alert("crypto-miner", "critical", rip, f"connection to {rip}:{rp}, a crypto-mining / backdoor port: "
                                                       + who(p), key=f"mport:{rip}:{rp}:{p['exe']}")
                continue
            if rp in allow_ports:
                continue
            owners = owners if owners is not None else socket_owners()
            p = pinfo(owners.get(ino, -1))
            if not p:
                continue  # owner already gone: can't tell who it was (it'll show again if it repeats)
            key = f"{p['exe']}|{rip}|{rp}" if cls == "internal" else f"{p['exe']}|{cls}|{rp}"
            if key in base["out"]:
                continue
            if cls == "public" and trusted.ok(p["exe"], rip, rp):
                continue  # Ubuntu's own update jobs / update servers: not reported, not learned
            base["out"].add(key)
            changed = True
            if learning:
                continue
            if cls == "internal":
                alert("lateral-movement", "high", rip, f"a program on {node()} connected to another of our servers "
                                                       f"({rip}:{rp}) in a way never seen before: " + who(p), key="out:" + key)
            else:
                alert("outbound-connection", "high", rip, f"a program on {node()} that never talked out before "
                                                          f"connected to {rip}:{rp}: " + who(p), key="out:" + key)
        if changed:
            save()
        if learning and time.time() + every >= base["learn_until"]:
            L.info("learning finished: %d outbound, %d listening entries", len(base["out"]), len(base["listen"]))
            save()
        # data theft: bytes this server uploaded on connections it started, per remote address
        now = time.time()
        for (l, r), acked in ss_bytes().items():
            lip_, lp_ = split_hp(l)
            rip_, rp_ = split_hp(r)
            if lp_ in listening or where(rip_, internal) != "public" or rip_ in c.get("exfil_allow", []):
                continue
            prev = sent_last.get((l, r))
            sent_last[(l, r)] = acked
            if prev is not None and acked > prev:
                sent[rip_].append((now, acked - prev))
        for rip_, dq in list(sent.items()):
            while dq and now - dq[0][0] > exfil_win:
                dq.popleft()
            total = sum(b for _, b in dq)
            if not dq:
                del sent[rip_]
            elif total > exfil_mb * 1_000_000 and exfil_once.first(rip_):
                alert("data-exfil", "high", rip_, f"{node()} uploaded {total // 1_000_000} MB to {rip_} in "
                                                  f"{exfil_win // 60} min (possible data theft)", key=f"exfil:{rip_}:{int(now)}")
        if len(sent_last) > 5000:
            sent_last.clear()
        time.sleep(every)


# ---------------- heartbeat ----------------
def running(names):
    for d in os.listdir("/proc"):
        if d.isdigit():
            try:
                if open(f"/proc/{d}/comm").read().strip() in names:
                    return True
            except OSError:
                continue
    return False


def heartbeat():
    cc = config()["controller"]
    url = f"http://{cc['host']}:{cc['port']}/api/heartbeat"
    every = C().get("heartbeat_every", 30)
    while True:
        try:
            post_signed(url, {"node": node(), "ts": time.time(),
                              "suricata": running({"Suricata-Main", "suricata"}),
                              "fail2ban": running({"fail2ban-server", "f2b/server"})}, timeout=5)
        except Exception as e:
            L.debug("heartbeat failed: %s", e)
        time.sleep(every)


def start():
    jobs = {"logins": logins, "files": files, "processes": processes, "network": network, "heartbeat": heartbeat}
    off = set(C().get("disable", []))
    for name, fn in jobs.items():
        if name not in off:
            threading.Thread(target=guard, args=(name, fn), daemon=True, name="hw-" + name).start()
    L.info("host watch running: %s", ", ".join(n for n in jobs if n not in off))


def guard(name, fn):
    """A crash in one check must not stop the others: log it and restart that check."""
    while True:
        try:
            fn()
        except Exception as e:
            L.error("host watch '%s' crashed (%s); restarting it in 10 s", name, e)
            time.sleep(10)
