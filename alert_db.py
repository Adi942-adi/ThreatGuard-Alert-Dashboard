"""SQLite database for persistent alert storage."""
import sqlite3
import json
import threading
from pathlib import Path
from contextlib import contextmanager
from datetime import datetime
from typing import Optional, List, Dict, Any

BASE = Path(__file__).resolve().parent
DB_PATH = BASE / "alerts.db"
_DB_LOCK = threading.Lock()
_INITIALIZED = False


def _init_db():
    """Initialize the database schema."""
    global _INITIALIZED
    with _DB_LOCK:
        if _INITIALIZED:
            return
        conn = sqlite3.connect(DB_PATH)
        try:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    alert_type TEXT NOT NULL,
                    title TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    file_path TEXT,
                    file_name TEXT,
                    sha256 TEXT,
                    file_size INTEGER,
                    process_name TEXT,
                    process_pid INTEGER,
                    port INTEGER,
                    registry_entry TEXT,
                    reason TEXT,
                    recommendation TEXT
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_timestamp ON alerts(timestamp DESC)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_severity ON alerts(severity)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_file_path ON alerts(file_path)")
            conn.commit()
        finally:
            conn.close()
        _INITIALIZED = True


@contextmanager
def _get_conn():
    """Get a database connection with row factory."""
    _init_db()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def add_alert(
    severity: str,
    alert_type: str,
    title: str,
    detail: str,
    file_path: Optional[str] = None,
    file_name: Optional[str] = None,
    sha256_hash: Optional[str] = None,
    file_size: Optional[int] = None,
    process_name: Optional[str] = None,
    process_pid: Optional[int] = None,
    port: Optional[int] = None,
    registry_entry: Optional[str] = None,
    reason: Optional[str] = None,
    recommendation: Optional[str] = None,
) -> int:
    """Add an alert to the database. Returns the alert ID."""
    _init_db()
    timestamp = datetime.now().isoformat()
    with _get_conn() as conn:
        cursor = conn.execute(
            """
            INSERT INTO alerts (
                timestamp, severity, alert_type, title, detail,
                file_path, file_name, sha256, file_size,
                process_name, process_pid, port, registry_entry,
                reason, recommendation
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp, severity, alert_type, title, detail,
                file_path, file_name, sha256_hash, file_size,
                process_name, process_pid, port, registry_entry,
                reason, recommendation
            ),
        )
        conn.commit()
        return cursor.lastrowid


def get_alert(alert_id: int) -> Optional[Dict[str, Any]]:
    """Get a single alert by ID."""
    with _get_conn() as conn:
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        return dict(row) if row else None


def get_alerts(
    severity: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = 100,
    offset: int = 0,
) -> List[Dict[str, Any]]:
    """Get alerts with optional filtering."""
    with _get_conn() as conn:
        query = "SELECT * FROM alerts WHERE 1=1"
        params = []
        if severity:
            query += " AND severity = ?"
            params.append(severity)
        if search:
            query += " AND (title LIKE ? OR detail LIKE ? OR file_path LIKE ? OR file_name LIKE ?)"
            search_term = f"%{search}%"
            params.extend([search_term, search_term, search_term, search_term])
        query += " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        rows = conn.execute(query, params).fetchall()
        return [dict(row) for row in rows]


def get_alert_count(severity: Optional[str] = None, search: Optional[str] = None) -> int:
    """Get total count of alerts with optional filtering."""
    with _get_conn() as conn:
        query = "SELECT COUNT(*) FROM alerts WHERE 1=1"
        params = []
        if severity:
            query += " AND severity = ?"
            params.append(severity)
        if search:
            query += " AND (title LIKE ? OR detail LIKE ? OR file_path LIKE ? OR file_name LIKE ?)"
            search_term = f"%{search}%"
            params.extend([search_term, search_term, search_term, search_term])
        return conn.execute(query, params).fetchone()[0]


def get_severity_counts() -> Dict[str, int]:
    """Get count of alerts per severity."""
    with _get_conn() as conn:
        rows = conn.execute("SELECT severity, COUNT(*) as count FROM alerts GROUP BY severity").fetchall()
        return {row["severity"]: row["count"] for row in rows}