#!/usr/bin/env python3
"""Test the app's MariaDB login on the real PC, the way an app would use it (PyMySQL driver).

Reads the login from the file given as the first argument (default /root/appdb.cnf); the password is never printed.
The PC keeps no copy: bring the laptop file (build/uat/appdb.cnf) for the run and remove it after.
Run on the PC as root:   python3 /root/test_appdb.py
Needs: apt install python3-pymysql

Checks: login, version, the right database, write + read back (table db_check, one row per run, kept so you can
see the data survive a restart or a Detach lock/unlock), a transaction rollback, that the app user cannot read
other databases, and that MariaDB listens on localhost only.
"""
import configparser
import socket
import sys
import time

try:
    import pymysql
except ImportError:
    sys.exit("FAIL: PyMySQL missing: apt install python3-pymysql")

CNF = sys.argv[1] if len(sys.argv) > 1 else "/root/appdb.cnf"
ok_all = True


def check(name, ok, detail=""):
    global ok_all
    ok_all &= bool(ok)
    print(f"{'OK  ' if ok else 'FAIL'} {name}" + (f": {detail}" if detail else ""))


cp = configparser.ConfigParser()
if not cp.read(CNF) or "client" not in cp:
    sys.exit(f"FAIL: cannot read [client] from {CNF}")
c = cp["client"]
db = c.get("database")

try:
    t0 = time.time()
    conn = pymysql.connect(host=c.get("host", "127.0.0.1"), port=int(c.get("port", 3306)), user=c["user"],
                           password=c["password"], database=db, connect_timeout=5, autocommit=False)
    check("login", True, f"{c['user']}@{c.get('host')} in {int((time.time() - t0) * 1000)} ms")
except pymysql.err.OperationalError as e:
    check("login", False, str(e.args[-1]))
    sys.exit(1)

with conn.cursor() as cur:
    cur.execute("SELECT VERSION(), DATABASE(), CURRENT_USER()")
    ver, cur_db, who = cur.fetchone()
    check("server", True, ver)
    check("database", cur_db == db, cur_db)

    cur.execute("""CREATE TABLE IF NOT EXISTS db_check (
                     id INT AUTO_INCREMENT PRIMARY KEY,
                     at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                     host VARCHAR(64) NOT NULL,
                     note VARCHAR(255) NOT NULL) ENGINE=InnoDB""")
    note = f"test_appdb.py run {time.strftime('%Y-%m-%d %H:%M:%S')}"
    cur.execute("INSERT INTO db_check (host, note) VALUES (%s, %s)", (socket.gethostname(), note))
    new_id = cur.lastrowid
    conn.commit()
    cur.execute("SELECT note FROM db_check WHERE id=%s", (new_id,))
    row = cur.fetchone()
    check("write + read back", row and row[0] == note, f"row id {new_id}")
    cur.execute("SELECT COUNT(*), MIN(at), MAX(at) FROM db_check")
    n, first, last = cur.fetchone()
    check("rows kept", n >= 1, f"{n} rows (first {first}, last {last})")

    # a rolled-back write must leave nothing behind
    cur.execute("INSERT INTO db_check (host, note) VALUES (%s, 'rollback test')", (socket.gethostname(),))
    rid = cur.lastrowid
    conn.rollback()
    cur.execute("SELECT COUNT(*) FROM db_check WHERE id=%s", (rid,))
    check("transaction rollback", cur.fetchone()[0] == 0)

    # the app user must not see the server's own databases
    try:
        cur.execute("SELECT COUNT(*) FROM mysql.user")
        check("no access to other databases", False, "app user can read mysql.user")
    except pymysql.err.MySQLError:
        check("no access to other databases", True, "mysql.user refused")
conn.close()

# MariaDB must not answer on the public address
pub = None
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect(("192.0.2.1", 9))          # no packet is sent: only picks the outgoing address
    pub = s.getsockname()[0]
    s.close()
    with socket.create_connection((pub, int(c.get("port", 3306))), timeout=2):
        check("localhost only", False, f"port open on {pub}")
except OSError:
    check("localhost only", True, f"not reachable on {pub}" if pub else "")

print("\nRESULT:", "ALL OK" if ok_all else "SOMETHING FAILED")
sys.exit(0 if ok_all else 1)
