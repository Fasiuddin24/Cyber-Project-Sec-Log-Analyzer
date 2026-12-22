"""Persistence: SQLite (primary), plus JSON and CSV exports of alerts."""
import csv
import json
import sqlite3
from pathlib import Path
from typing import List

from .models import Alert, Event

_CSV_DANGEROUS_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _csv_safe(value) -> str:
    """Neutralize spreadsheet formula injection from log-derived text."""
    text = str(value)
    return "'" + text if text and text[0] in _CSV_DANGEROUS_PREFIXES else text


def _ensure_parent(path) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def save_sqlite(path, events: List[Event], alerts: List[Alert], summary: dict, input_name: str) -> None:
    """Write events, alerts and the run summary. Tables are recreated each run,
    so repeated runs on the same input give identical results."""
    p = _ensure_parent(path)
    with sqlite3.connect(p) as conn:
        conn.executescript("""
            DROP TABLE IF EXISTS events;
            DROP TABLE IF EXISTS alerts;
            DROP TABLE IF EXISTS run_summary;
            CREATE TABLE events (
                event_id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL, source TEXT,
                event_type TEXT NOT NULL, username TEXT, source_ip TEXT, message TEXT);
            CREATE TABLE alerts (
                alert_id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, rule_id TEXT NOT NULL,
                rule_name TEXT NOT NULL, severity TEXT NOT NULL, affected_entity TEXT,
                reason TEXT, evidence_event_ids TEXT, evidence_summary TEXT);
            CREATE TABLE run_summary (key TEXT PRIMARY KEY, value TEXT);
        """)
        conn.executemany(
            "INSERT INTO events VALUES (?,?,?,?,?,?,?)",
            [(e.event_id, e.timestamp.isoformat(), e.source, e.event_type,
              e.username, e.source_ip, e.message) for e in events])
        conn.executemany(
            "INSERT INTO alerts VALUES (?,?,?,?,?,?,?,?,?)",
            [(a.alert_id, a.timestamp.isoformat(), a.rule_id, a.rule_name, a.severity,
              a.affected_entity, a.reason, json.dumps(a.evidence_event_ids), a.evidence_summary())
             for a in alerts])
        rows = [("input_file", input_name)] + [(k, json.dumps(v)) for k, v in summary.items()]
        conn.executemany("INSERT INTO run_summary VALUES (?,?)", rows)


def save_alerts_json(path, alerts: List[Alert], summary: dict) -> None:
    p = _ensure_parent(path)
    with open(p, "w", encoding="utf-8") as fh:
        json.dump({"summary": summary, "alerts": [a.to_dict() for a in alerts]}, fh, indent=2)


def save_alerts_csv(path, alerts: List[Alert]) -> None:
    p = _ensure_parent(path)
    fields = ["alert_id", "timestamp", "rule_id", "rule_name", "severity",
              "affected_entity", "reason", "evidence_event_ids", "evidence_summary"]
    with open(p, "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for a in alerts:
            d = a.to_dict()
            d["evidence_event_ids"] = ";".join(str(i) for i in d["evidence_event_ids"])
            writer.writerow({k: _csv_safe(v) for k, v in d.items()})
