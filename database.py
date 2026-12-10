"""SQLite persistence for frame-by-frame evidence and alert history."""
import sqlite3, json
from pathlib import Path
from dataclasses import asdict
from typing import Iterable
from engine import Observation, Alert

DB_PATH = Path(__file__).parent / "sentinelx.db"

def connect():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with connect() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS observations (
          frame_id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, description TEXT NOT NULL,
          zone TEXT, latitude REAL, longitude REAL, altitude_m REAL, object_type TEXT,
          object_label TEXT, color TEXT, activity TEXT, entity_key TEXT, confidence REAL
        );
        CREATE INDEX IF NOT EXISTS idx_obs_time ON observations(timestamp);
        CREATE INDEX IF NOT EXISTS idx_obs_object ON observations(object_type, object_label);
        CREATE INDEX IF NOT EXISTS idx_obs_zone ON observations(zone);
        CREATE TABLE IF NOT EXISTS alerts (
          alert_id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, severity TEXT,
          title TEXT, explanation TEXT, zone TEXT, evidence_frames TEXT, rule_id TEXT
        );
        """)

def save_observations(items: Iterable[Observation]):
    with connect() as c:
        for o in items:
            d = asdict(o)
            c.execute("""INSERT OR REPLACE INTO observations VALUES
            (:frame_id,:timestamp,:description,:zone,:latitude,:longitude,:altitude_m,
             :object_type,:object_label,:color,:activity,:entity_key,:confidence)""", d)

def save_alerts(items: Iterable[Alert]):
    with connect() as c:
        for a in items:
            d = asdict(a); d["evidence_frames"] = json.dumps(d["evidence_frames"])
            c.execute("""INSERT OR REPLACE INTO alerts VALUES
            (:alert_id,:timestamp,:severity,:title,:explanation,:zone,:evidence_frames,:rule_id)""", d)

def replace_alerts(items: Iterable[Alert]):
    """Alerts are derived from observations, so drop stale ones before saving."""
    with connect() as c:
        c.execute("DELETE FROM alerts")
    save_alerts(items)

def load_observations():
    with connect() as c:
        return [dict(r) for r in c.execute("SELECT * FROM observations ORDER BY timestamp")]

def load_alerts():
    with connect() as c:
        rows = [dict(r) for r in c.execute("SELECT * FROM alerts ORDER BY timestamp DESC")]
    for r in rows: r["evidence_frames"] = json.loads(r["evidence_frames"] or "[]")
    return rows

def clear_all():
    with connect() as c:
        c.execute("DELETE FROM observations"); c.execute("DELETE FROM alerts")