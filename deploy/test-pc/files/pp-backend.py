"""Test backend API (stands in for the real backend on the PC): reads from MariaDB."""
import json, pymysql
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def db():
    return pymysql.connect(unix_socket="/run/mysqld/mysqld.sock", user="ppapp", password="ppapp", database="ppdb",
                           connect_timeout=3)


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        try:
            with db() as c, c.cursor() as cur:
                if self.path == "/api/health":
                    cur.execute("SELECT 1")
                    return self.reply(200, {"ok": True})
                if self.path == "/api/items":
                    cur.execute("SELECT id, name FROM items ORDER BY id")
                    return self.reply(200, {"items": [{"id": i, "name": n} for i, n in cur.fetchall()]})
            self.reply(404, {"error": "not found"})
        except Exception as e:
            self.reply(503, {"error": f"database unavailable: {type(e).__name__}"})


ThreadingHTTPServer(("0.0.0.0", 8000), H).serve_forever()
