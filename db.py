"""SQLite-lag for scan-jobber og funn."""
import sqlite3
import json
import time
import os

DB_PATH = os.environ.get("RECONDECK_DB", "recondeck.db")


def get_conn():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def init_db():
    conn = get_conn()
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS jobs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT,
        scope TEXT,
        modules TEXT,
        status TEXT DEFAULT 'queued',
        created REAL,
        started REAL,
        finished REAL
    );
    CREATE TABLE IF NOT EXISTS commands (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        job_id INTEGER,
        module TEXT,
        label TEXT,
        argv TEXT,
        status TEXT DEFAULT 'queued',
        rc INTEGER,
        started REAL,
        finished REAL,
        stdout_tail TEXT,
        stderr_tail TEXT,
        summary TEXT
    );
    CREATE TABLE IF NOT EXISTS findings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        job_id INTEGER,
        kind TEXT,
        ip TEXT,
        hostname TEXT,
        port INTEGER,
        proto TEXT,
        service TEXT,
        detail TEXT
    );
    """)
    conn.commit()
    conn.close()


def create_job(name, scope, modules):
    conn = get_conn()
    cur = conn.execute(
        "INSERT INTO jobs(name,scope,modules,status,created) VALUES(?,?,?,?,?)",
        (name, scope, json.dumps(modules), "queued", time.time()))
    conn.commit()
    jid = cur.lastrowid
    conn.close()
    return jid


def set_job_status(job_id, status, field=None):
    conn = get_conn()
    if field:
        conn.execute(f"UPDATE jobs SET status=?, {field}=? WHERE id=?",
                     (status, time.time(), job_id))
    else:
        conn.execute("UPDATE jobs SET status=? WHERE id=?", (status, job_id))
    conn.commit()
    conn.close()


def add_command(job_id, module, label, argv):
    conn = get_conn()
    cur = conn.execute(
        "INSERT INTO commands(job_id,module,label,argv,status) VALUES(?,?,?,?,?)",
        (job_id, module, label, json.dumps(argv), "queued"))
    conn.commit()
    cid = cur.lastrowid
    conn.close()
    return cid


def update_command(cid, **kw):
    if not kw:
        return
    cols = ", ".join(f"{k}=?" for k in kw)
    vals = list(kw.values()) + [cid]
    conn = get_conn()
    conn.execute(f"UPDATE commands SET {cols} WHERE id=?", vals)
    conn.commit()
    conn.close()


def add_finding(job_id, kind, ip="", hostname="", port=None, proto="",
                service="", detail=""):
    conn = get_conn()
    conn.execute("""INSERT INTO findings(job_id,kind,ip,hostname,port,proto,service,detail)
                    VALUES(?,?,?,?,?,?,?,?)""",
                 (job_id, kind, ip, hostname, port, proto, service, detail))
    conn.commit()
    conn.close()


def jobs():
    conn = get_conn()
    rows = conn.execute("SELECT * FROM jobs ORDER BY id DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def job(job_id):
    conn = get_conn()
    j = conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
    cmds = conn.execute("SELECT * FROM commands WHERE job_id=? ORDER BY id",
                        (job_id,)).fetchall()
    finds = conn.execute("SELECT * FROM findings WHERE job_id=? ORDER BY ip,port",
                         (job_id,)).fetchall()
    conn.close()
    return (dict(j) if j else None,
            [dict(c) for c in cmds],
            [dict(f) for f in finds])
