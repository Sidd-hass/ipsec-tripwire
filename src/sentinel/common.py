"""Shared helpers: config, HMAC-signed JSON messages, tiny HTTP utilities."""
import hashlib, hmac, json, logging, os, secrets, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CONFIG_PATH = os.environ.get("SENTINEL_CONFIG", "/etc/sentinel/sentinel.json")
_cfg = None


def config():
    global _cfg
    if _cfg is None:
        with open(CONFIG_PATH) as f:
            _cfg = json.load(f)
    return _cfg


def secret():
    return config()["shared_secret"].encode()


def log(name):
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s.%(msecs)03d %(name)s %(levelname)s %(message)s",
                        datefmt="%H:%M:%S")
    return logging.getLogger(name)


# ---------- signed control-plane messages (mgmt network) ----------
_seen = {}
_seen_lock = threading.Lock()
MAX_SKEW = 30


def sign(body: bytes):
    ts, nonce = str(int(time.time())), secrets.token_hex(8)
    mac = hmac.new(secret(), f"{ts}.{nonce}.".encode() + body, hashlib.sha256).hexdigest()
    return {"X-Sentinel-Ts": ts, "X-Sentinel-Nonce": nonce, "X-Sentinel-Sig": mac}


def verify(headers, body: bytes) -> bool:
    ts, nonce, sig = (headers.get(h, "") for h in ("X-Sentinel-Ts", "X-Sentinel-Nonce", "X-Sentinel-Sig"))
    try:
        if abs(time.time() - int(ts)) > MAX_SKEW:
            return False
    except ValueError:
        return False
    exp = hmac.new(secret(), f"{ts}.{nonce}.".encode() + body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(exp, sig):
        return False
    with _seen_lock:  # replay protection
        now = time.time()
        for k in [k for k, t in _seen.items() if now - t > MAX_SKEW * 2]:
            del _seen[k]
        if nonce in _seen:
            return False
        _seen[nonce] = now
    return True


def post_signed(url, payload, timeout=2.0):
    body = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/json", **sign(body)})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read() or b"{}")


class JSONHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "web"

    def version_string(self):
        return "web"  # never reveal software name or version to clients

    def log_message(self, *a):
        pass

    def read_body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def send_json(self, code, obj):
        data = json.dumps(obj, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def signed_json(self):
        body = self.read_body()
        if not verify(self.headers, body):
            self.send_json(401, {"error": "bad signature"})
            return None
        return json.loads(body or b"{}")


def serve(handler, host, port):
    import socket
    srv = ThreadingHTTPServer((host, port), handler, bind_and_activate=False)
    srv.daemon_threads = True
    srv.allow_reuse_address = True
    srv.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    # IP_FREEBIND: start even if the interface address is gone (e.g. NIC link cut by the kill switch)
    srv.socket.setsockopt(socket.IPPROTO_IP, getattr(socket, "IP_FREEBIND", 15), 1)
    srv.server_bind()
    srv.server_activate()
    return srv
