"""Stores alerts in a small SQLite file (data/alerts.db) so they survive after a capture stops."""
import os
import sqlite3
import threading
import time
from contextlib import closing

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(ROOT, "data")
DB_PATH = os.path.join(DATA_DIR, "alerts.db")
_lock = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    created   REAL NOT NULL,
    time      TEXT,
    source    TEXT,
    type      TEXT NOT NULL,
    severity  TEXT NOT NULL,
    ip        TEXT,
    message   TEXT,
    mitre     TEXT,
    detector  TEXT,
    score     REAL,
    reviewed  INTEGER NOT NULL DEFAULT 0
)
"""


def _connect():
    os.makedirs(DATA_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init():
    with _lock, closing(_connect()) as conn, conn:
        conn.execute(SCHEMA)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created DESC)")


def save_alerts(alerts, source):
    """Insert alerts and put the new database id on each one. Returns the same list."""
    if not alerts:
        return alerts
    now = time.time()
    with _lock, closing(_connect()) as conn, conn:
        for a in alerts:
            cur = conn.execute(
                "INSERT INTO alerts (created, time, source, type, severity, ip, message, mitre, detector, score)"
                " VALUES (?,?,?,?,?,?,?,?,?,?)",
                (now, a.get("time"), source, a.get("type", "Unknown"), a.get("severity", "Medium"),
                 a.get("ip"), a.get("message"), a.get("mitre"), a.get("detector", "rule"), a.get("score")))
            a["id"] = cur.lastrowid
    return alerts


def _row(r):
    d = dict(r)
    d["reviewed"] = bool(d["reviewed"])
    return d


def list_alerts(severity=None, type_=None, status=None, q=None, limit=500):
    where, params = [], []
    if severity in ("High", "Medium", "Low"):
        where.append("severity = ?"); params.append(severity)
    if type_:
        where.append("type = ?"); params.append(type_)
    if status == "open":
        where.append("reviewed = 0")
    elif status == "reviewed":
        where.append("reviewed = 1")
    if q:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        where.append("(ip LIKE ? ESCAPE '\\' OR message LIKE ? ESCAPE '\\' OR source LIKE ? ESCAPE '\\')")
        params += [like, like, like]
    sql = "SELECT * FROM alerts"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(max(1, min(int(limit), 2000)))
    with _lock, closing(_connect()) as conn:
        return [_row(r) for r in conn.execute(sql, params)]


def set_reviewed(alert_id, reviewed=True):
    with _lock, closing(_connect()) as conn, conn:
        cur = conn.execute("UPDATE alerts SET reviewed = ? WHERE id = ?", (1 if reviewed else 0, alert_id))
        return cur.rowcount > 0


def mark_all_reviewed():
    with _lock, closing(_connect()) as conn, conn:
        cur = conn.execute("UPDATE alerts SET reviewed = 1 WHERE reviewed = 0")
        return cur.rowcount


def clear_reviewed():
    with _lock, closing(_connect()) as conn, conn:
        cur = conn.execute("DELETE FROM alerts WHERE reviewed = 1")
        return cur.rowcount


def stats():
    with _lock, closing(_connect()) as conn:
        one = lambda sql: conn.execute(sql).fetchone()[0]
        by_type = {r[0]: r[1] for r in conn.execute("SELECT type, COUNT(*) FROM alerts GROUP BY type ORDER BY 2 DESC")}
        by_det = {r[0]: r[1] for r in conn.execute("SELECT detector, COUNT(*) FROM alerts GROUP BY detector")}
        return {
            "total": one("SELECT COUNT(*) FROM alerts"),
            "high": one("SELECT COUNT(*) FROM alerts WHERE severity = 'High'"),
            "open": one("SELECT COUNT(*) FROM alerts WHERE reviewed = 0"),
            "ml": one("SELECT COUNT(*) FROM alerts WHERE detector LIKE '%ml%'"),
            "by_type": by_type,
            "by_detector": by_det,
        }