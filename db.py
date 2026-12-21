"""
Database Module for CyberThreatX
Handles all SQLite operations for storing and retrieving threat alerts.
"""
import sqlite3
import json
import logging
import time
import functools
import config
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional
from contextlib import contextmanager


# Database file path
DB_FILE = config.DB_PATH

# Password hashing
from werkzeug.security import generate_password_hash, check_password_hash

logger = logging.getLogger(__name__)


@contextmanager
def get_connection(db_path: str = config.DB_PATH):
    """Provides a managed database connection with WAL mode and row factory.
    
    The connection is configured with a 30s timeout and WAL mode for 
    concurrency.
    """
    conn = sqlite3.connect(db_path, timeout=30)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.commit()  # Ensure WAL is active
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception as e:
        conn.rollback()
        raise e
    finally:
        conn.close()


def _retry_on_locked(max_retries=3, base_delay=0.1):
    """Decorator that retries a function on 'database is locked' errors.

    Skips retry if a `conn` kwarg is passed (caller owns the transaction).
    Uses exponential backoff: 0.1s, 0.2s, 0.4s.
    """
    def decorator(func):
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            if kwargs.get('conn') is not None:
                return func(*args, **kwargs)
            for attempt in range(max_retries + 1):
                try:
                    return func(*args, **kwargs)
                except sqlite3.OperationalError as e:
                    if 'database is locked' in str(e) and attempt < max_retries:
                        delay = base_delay * (2 ** attempt)
                        logger.warning(
                            f"[RETRY] Database locked in {func.__name__}, "
                            f"attempt {attempt + 1}/{max_retries}, "
                            f"retrying in {delay:.2f}s"
                        )
                        time.sleep(delay)
                    else:
                        raise
        return wrapper
    return decorator


def init_db(db_path: str = config.DB_PATH) -> None:
    """Initializes the database schema and performs necessary migrations.

    Args:
        db_path: Path to the database file.
    """
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        
        # 1. Alerts Table (Updated for v1.1)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                rule_name TEXT NOT NULL,
                severity TEXT NOT NULL,
                score INTEGER NOT NULL,
                event_id INTEGER NOT NULL,
                computer TEXT NOT NULL,
                description TEXT NOT NULL,
                mitre_technique TEXT DEFAULT '',
                raw_event TEXT NOT NULL,
                status TEXT DEFAULT 'new',
                assigned_to INTEGER,
                threat_intel TEXT,
                anomaly_score REAL DEFAULT 0.0,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)
        
        # Migration: Add status, assigned_to, and threat_intel columns if they don't exist
        cursor.execute("PRAGMA table_info(alerts)")
        columns = [row['name'] for row in cursor.fetchall()]
        
        if 'status' not in columns:
            cursor.execute("ALTER TABLE alerts ADD COLUMN status TEXT DEFAULT 'new'")
        if 'assigned_to' not in columns:
            cursor.execute("ALTER TABLE alerts ADD COLUMN assigned_to INTEGER")
        if 'threat_intel' not in columns:
            cursor.execute("ALTER TABLE alerts ADD COLUMN threat_intel TEXT")
        if 'anomaly_score' not in columns:
            cursor.execute("ALTER TABLE alerts ADD COLUMN anomaly_score REAL DEFAULT 0.0")
        if 'mitre_tactic' not in columns:
            cursor.execute("ALTER TABLE alerts ADD COLUMN mitre_tactic TEXT DEFAULT ''")
        if 'source_file' not in columns:
            cursor.execute("ALTER TABLE alerts ADD COLUMN source_file TEXT DEFAULT ''")
            
        # 2. Users Table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'analyst',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)
        
        # 3. Correlation Alerts Table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS correlation_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                correlation_name TEXT NOT NULL,
                description TEXT,
                severity TEXT,
                start_time TEXT NOT NULL,
                end_time TEXT NOT NULL,
                group_key TEXT,
                contributing_alert_ids TEXT, -- JSON list
                status TEXT DEFAULT 'new',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)
        
        # 4. Alert Comments Table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS alert_comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id INTEGER NOT NULL,
                user_id INTEGER,
                comment TEXT NOT NULL,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (alert_id) REFERENCES alerts(id),
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        """)
        
        # 5. Audit Log Table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                action TEXT NOT NULL,
                target_type TEXT,
                target_id INTEGER,
                details TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        """)
        
        # 6. Threat Intel Cache Table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS threat_intel_cache (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ioc_type TEXT NOT NULL,
                ioc_value TEXT NOT NULL,
                source TEXT NOT NULL,
                result TEXT, -- JSON string
                last_queried TEXT DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(ioc_type, ioc_value, source)
            )
        """)
        
        # 7. Event Baseline Table (for ML Scoring)
        cursor.execute("PRAGMA table_info(event_baseline)")
        baseline_columns = {row['name'] for row in cursor.fetchall()}
        expected_columns = {
            'computer',
            'event_type',
            'average_count',
            'peak_count',
            'last_updated'
        }
        if baseline_columns and baseline_columns != expected_columns:
            cursor.execute("DROP TABLE IF EXISTS event_baseline")

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS event_baseline (
                computer TEXT NOT NULL,
                event_type TEXT NOT NULL,
                average_count REAL,
                peak_count INTEGER,
                last_updated TEXT DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (computer, event_type)
            )
        """)
        
        # 8. Notifications Table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                message TEXT NOT NULL,
                type TEXT DEFAULT 'info', -- info, success, warning, danger
                is_read INTEGER DEFAULT 0,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        """)
        
        # 9. Runtime settings (key/value, editable from the UI)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT,
                updated_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # 10. Files already scanned (prevents duplicate alerts on re-scan)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS processed_files (
                path TEXT NOT NULL,
                size INTEGER NOT NULL,
                mtime REAL NOT NULL,
                events INTEGER DEFAULT 0,
                alerts INTEGER DEFAULT 0,
                processed_at TEXT DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (path, size, mtime)
            )
        """)

        # Indexes
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_alert_dedupe ON alerts(rule_name, computer, timestamp)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_alert_created ON alerts(created_at)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_alert_severity ON alerts(severity)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_alert_status ON alerts(status)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_alert_assigned ON alerts(assigned_to)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_corr_status ON correlation_alerts(status)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_intel_ioc ON threat_intel_cache(ioc_value)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_notif_user ON notifications(user_id)")
        
        logger.info(f"[✓] Database initialized/upgraded: {db_path}")


@_retry_on_locked()
def add_notification(user_id: int, message: str, type: str = 'info', db_path: str = config.DB_PATH) -> int:
    """Adds a new notification for a user."""
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO notifications (user_id, message, type) VALUES (?, ?, ?)",
            (user_id, message, type)
        )
        return cursor.lastrowid

def get_notifications(user_id: int, limit: int = 15, db_path: str = config.DB_PATH) -> List[Dict[str, Any]]:
    """Gets recent notifications for a user."""
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM notifications WHERE user_id = ? OR user_id IS NULL ORDER BY created_at DESC LIMIT ?",
            (user_id, limit)
        )
        return [dict(row) for row in cursor.fetchall()]

@_retry_on_locked()
def mark_notifications_as_read(user_id: int, db_path: str = config.DB_PATH):
    """Marks all notifications for a user as read."""
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE notifications SET is_read = 1 WHERE user_id = ? OR user_id IS NULL", (user_id,))


@_retry_on_locked()
def insert_alert(alert_dict: Dict[str, Any], db_path: str = config.DB_PATH, dedupe: bool = True) -> int:
    """Inserts a new alert into the database.

    Args:
        alert_dict: A dictionary containing the alert data.
        db_path: Output database file path.
        dedupe: Skip the insert (returning 0) when an identical alert
            (same rule, host, event time and event id) already exists.

    Returns:
        The ID of the inserted alert row, or 0 when it was a duplicate.
    """
    with get_connection(db_path) as conn:
        cursor = conn.cursor()

        if dedupe:
            cursor.execute(
                "SELECT id FROM alerts WHERE rule_name = ? AND computer = ? AND timestamp = ? AND event_id = ? LIMIT 1",
                (alert_dict.get('rule_name', ''), alert_dict.get('computer', ''),
                 str(alert_dict.get('timestamp', '')), alert_dict.get('event_id', -1))
            )
            if cursor.fetchone():
                return 0

        # Convert raw_event to JSON string
        raw_event_json = json.dumps(alert_dict.get('raw_event', {}), default=str)
        
        # Get current timestamp
        created_at = datetime.utcnow().isoformat()
        
        cursor.execute("""
            INSERT INTO alerts (
                timestamp, rule_name, severity, score, event_id,
                computer, description, mitre_technique, raw_event,
                status, assigned_to, threat_intel, anomaly_score, created_at,
                mitre_tactic, source_file
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            str(alert_dict.get('timestamp', '')),
            alert_dict.get('rule_name', ''),
            alert_dict.get('severity', ''),
            alert_dict.get('score', 0),
            alert_dict.get('event_id', -1), # Default to -1 (N/A)
            alert_dict.get('computer', ''),
            alert_dict.get('description', ''),
            alert_dict.get('mitre_technique', ''),
            raw_event_json,
            alert_dict.get('status', 'new'),
            alert_dict.get('assigned_to'),
            alert_dict.get('threat_intel'),
            alert_dict.get('anomaly_score', 0.0),
            created_at,
            alert_dict.get('mitre_tactic', ''),
            alert_dict.get('source_file', '')
        ))
        
        alert_id = cursor.lastrowid
        
        return alert_id


_SORTS = {
    'newest': "created_at DESC, id DESC",
    'oldest': "created_at ASC, id ASC",
    'event_new': "timestamp DESC",
    'score': "score DESC, id DESC",
    'severity': "CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, score DESC",
}


def _build_alert_where(filters: Optional[Dict[str, Any]]):
    """Builds the WHERE clause and parameters shared by list/count/export queries."""
    where, params = ["1=1"], []
    f = filters or {}
    if f.get('severity'):
        where.append("severity = ?")
        params.append(f['severity'])
    if f.get('status'):
        where.append("status = ?")
        params.append(f['status'])
    if f.get('rule_name'):
        where.append("rule_name = ?")
        params.append(f['rule_name'])
    if f.get('computer'):
        where.append("computer = ?")
        params.append(f['computer'])
    if f.get('technique'):
        where.append("(mitre_technique = ? OR mitre_technique LIKE ?)")
        params.extend([f['technique'], f['technique'] + '.%'])
    if f.get('tactic'):
        where.append("mitre_tactic = ?")
        params.append(f['tactic'])
    if f.get('assigned_to'):
        if str(f['assigned_to']) == 'none':
            where.append("assigned_to IS NULL")
        else:
            where.append("assigned_to = ?")
            params.append(int(f['assigned_to']))
    if f.get('start_date'):
        where.append("substr(replace(timestamp, 'T', ' '), 1, 10) >= ?")
        params.append(f['start_date'][:10])
    if f.get('end_date'):
        where.append("substr(replace(timestamp, 'T', ' '), 1, 10) <= ?")
        params.append(f['end_date'][:10])
    if f.get('q'):
        like = f"%{f['q']}%"
        where.append("(rule_name LIKE ? OR computer LIKE ? OR description LIKE ? OR mitre_technique LIKE ? OR raw_event LIKE ?)")
        params.extend([like] * 5)
    return " AND ".join(where), params


def get_alerts(
    filters: Optional[Dict[str, Any]] = None,
    limit: int = 100,
    offset: int = 0,
    db_path: str = DB_FILE,
    sort: str = 'newest'
) -> List[Dict[str, Any]]:
    """
    Retrieve alerts from the database with optional filtering.

    Args:
        filters: Optional keys: severity, status, rule_name, computer,
            technique, tactic, assigned_to, start_date, end_date, q (free text).
        limit: Maximum number of results
        offset: Offset for pagination
        db_path: Path to SQLite database file
        sort: One of newest, oldest, event_new, score, severity

    Returns:
        List of alert dictionaries
    """
    where, params = _build_alert_where(filters)
    order = _SORTS.get(sort, _SORTS['newest'])
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            f"SELECT * FROM alerts WHERE {where} ORDER BY {order} LIMIT ? OFFSET ?",
            params + [limit, offset]
        )
        alerts = []
        for row in cursor.fetchall():
            alert = dict(row)
            try:
                alert['raw_event'] = json.loads(alert['raw_event'])
            except (TypeError, ValueError):
                alert['raw_event'] = {}
            alerts.append(alert)
        return alerts


def get_alert_by_id(alert_id: int, db_path: str = DB_FILE) -> Optional[Dict[str, Any]]:
    """
    Retrieve a single alert by ID.
    
    Args:
        alert_id: Alert ID
        db_path: Path to SQLite database file
        
    Returns:
        Alert dictionary or None if not found
    """
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,))
        row = cursor.fetchone()
        
        if row:
            alert = dict(row)
            try:
                alert['raw_event'] = json.loads(alert['raw_event'])
            except (TypeError, ValueError):
                alert['raw_event'] = {}
            return alert
        
        return None


def get_stats(db_path: str = DB_FILE) -> Dict[str, Any]:
    """
    Calculate statistics about alerts.
    
    Returns:
        Dictionary with statistics:
        - total_alerts: Total number of alerts
        - alerts_by_severity: Dict of severity -> count
        - top_rules: List of (rule_name, count) tuples
        - alerts_last_24h: Count of alerts in last 24 hours
    """
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        
        # Total alerts
        cursor.execute("SELECT COUNT(*) as count FROM alerts")
        total_alerts = cursor.fetchone()['count']
        
        # Alerts by severity
        cursor.execute("""
            SELECT severity, COUNT(*) as count
            FROM alerts
            GROUP BY severity
        """)
        alerts_by_severity = {row['severity']: row['count'] for row in cursor.fetchall()}
        
        # Top 5 rules
        cursor.execute("""
            SELECT rule_name, COUNT(*) as count
            FROM alerts
            GROUP BY rule_name
            ORDER BY count DESC
            LIMIT 5
        """)
        top_rules = [(row['rule_name'], row['count']) for row in cursor.fetchall()]
        
        # Alerts in last 24 hours
        twenty_four_hours_ago = (datetime.utcnow() - timedelta(hours=24)).isoformat()
        cursor.execute("""
            SELECT COUNT(*) as count
            FROM alerts
            WHERE created_at >= ?
        """, (twenty_four_hours_ago,))
        alerts_last_24h = cursor.fetchone()['count']
        
        return {
            'total_alerts': total_alerts,
            'alerts_by_severity': alerts_by_severity,
            'top_rules': top_rules,
            'alerts_last_24h': alerts_last_24h
        }


def get_alert_count(filters: Optional[Dict[str, Any]] = None, db_path: str = DB_FILE) -> int:
    """Total number of alerts matching the same filters as get_alerts() (for pagination)."""
    where, params = _build_alert_where(filters)
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(f"SELECT COUNT(*) AS count FROM alerts WHERE {where}", params)
        return cursor.fetchone()['count']


def get_unique_rules(db_path: str = DB_FILE) -> List[str]:
    """
    Get list of unique rule names in the database.
    
    Returns:
        List of rule names
    """
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT DISTINCT rule_name FROM alerts ORDER BY rule_name")
        return [row['rule_name'] for row in cursor.fetchall()]



# --- User Management ---

@_retry_on_locked()
def create_user(username: str, password_raw: str, role: str = 'analyst', db_path: str = DB_FILE) -> int:
    """Create a new user with a hashed password."""
    password_hash = generate_password_hash(password_raw)
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            (username, password_hash, role)
        )
        return cursor.lastrowid

def get_user_by_username(username: str, db_path: str = DB_FILE) -> Optional[Dict[str, Any]]:
    """Get user details by username."""
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
        row = cursor.fetchone()
        return dict(row) if row else None

def get_user_by_id(user_id: int, db_path: str = DB_FILE) -> Optional[Dict[str, Any]]:
    """Get user details by ID."""
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
        row = cursor.fetchone()
        return dict(row) if row else None

def verify_user(username: str, password_raw: str, db_path: str = DB_FILE) -> Optional[Dict[str, Any]]:
    """Verify user credentials and return user dict if successful."""
    user = get_user_by_username(username, db_path)
    if user and check_password_hash(user['password_hash'], password_raw):
        return user
    return None

@_retry_on_locked()
def update_user(user_id: int, username: str = None, password_raw: str = None, role: str = None, db_path: str = DB_FILE) -> bool:
    """Update user details."""
    updates = []
    params = []
    if username:
        updates.append("username = ?")
        params.append(username)
    if password_raw:
        updates.append("password_hash = ?")
        params.append(generate_password_hash(password_raw))
    if role:
        updates.append("role = ?")
        params.append(role)
    
    if not updates:
        return False
        
    params.append(user_id)
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(f"UPDATE users SET {', '.join(updates)} WHERE id = ?", params)
        return True

@_retry_on_locked()
def delete_user(user_id: int, db_path: str = DB_FILE) -> bool:
    """Delete a user."""
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM users WHERE id = ?", (user_id,))
        return True

# --- Alert Triage ---

@_retry_on_locked()
def update_alert_status(alert_id: int, status: str, user_id: int = None, db_path: str = DB_FILE, conn=None) -> bool:
    """Update alert status and log action."""
    if conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE alerts SET status = ? WHERE id = ?", (status, alert_id))
        log_action(user_id, 'update_status', 'alert', alert_id, f"Changed status to {status}", db_path, conn=conn)
        return True
    
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE alerts SET status = ? WHERE id = ?", (status, alert_id))
        log_action(user_id, 'update_status', 'alert', alert_id, f"Changed status to {status}", db_path, conn=conn)
        return True

@_retry_on_locked()
def assign_alert(alert_id: int, user_id: int, assigner_id: int = None, db_path: str = DB_FILE, conn=None) -> bool:
    """Assign alert to a user."""
    if conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE alerts SET assigned_to = ? WHERE id = ?", (user_id, alert_id))
        log_action(assigner_id, 'assign_alert', 'alert', alert_id, f"Assigned to user {user_id}", db_path, conn=conn)
        return True

    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE alerts SET assigned_to = ? WHERE id = ?", (user_id, alert_id))
        log_action(assigner_id, 'assign_alert', 'alert', alert_id, f"Assigned to user {user_id}", db_path, conn=conn)
        return True

@_retry_on_locked()
def add_alert_comment(alert_id: int, user_id: int, comment: str, db_path: str = DB_FILE) -> int:
    """Add a comment to an alert."""
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO alert_comments (alert_id, user_id, comment) VALUES (?, ?, ?)",
            (alert_id, user_id, comment)
        )
        comment_id = cursor.lastrowid
        log_action(user_id, 'add_comment', 'alert', alert_id, "Added comment", db_path, conn=conn)
        return comment_id

def get_alert_comments(alert_id: int, db_path: str = DB_FILE) -> List[Dict[str, Any]]:
    """Get all comments for an alert with usernames."""
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT c.*, u.username
            FROM alert_comments c
            LEFT JOIN users u ON c.user_id = u.id
            WHERE c.alert_id = ?
            ORDER BY c.created_at ASC
        """, (alert_id,))
        return [dict(row) for row in cursor.fetchall()]

# --- Correlation Management ---

def get_correlations(db_path: str = DB_FILE, limit: int = 100, offset: int = 0, status: str = None) -> List[Dict[str, Any]]:
    """Return a list of correlation alerts, optionally filtered by status."""
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        query = "SELECT * FROM correlation_alerts"
        params = []
        if status:
            query += " WHERE status = ?"
            params.append(status)
        query += " ORDER BY created_at DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        cursor.execute(query, params)
        rows = cursor.fetchall()
        return [dict(row) for row in rows]

def get_correlation_by_id(corr_id: int, db_path: str = DB_FILE) -> Optional[Dict[str, Any]]:
    """Retrieve a single correlation by ID."""
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM correlation_alerts WHERE id = ?", (corr_id,))
        row = cursor.fetchone()
        return dict(row) if row else None

@_retry_on_locked()
def insert_correlation_alert(data: Dict[str, Any], db_path: str = DB_FILE) -> int:
    """Insert a new correlation alert."""
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO correlation_alerts 
            (correlation_name, description, severity, start_time, end_time, group_key, contributing_alert_ids, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            data['correlation_name'],
            data['description'],
            data['severity'],
            data['start_time'],
            data['end_time'],
            data['group_key'],
            data.get('contributing_alert_ids', '[]'),
            data.get('status', 'new')
        ))
        return cursor.lastrowid

@_retry_on_locked()
def update_correlation_status(corr_id: int, status: str, db_path: str = DB_FILE) -> bool:
    """Update correlation status."""
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE correlation_alerts SET status = ? WHERE id = ?", (status, corr_id))
        return True

# --- Audit & Logging ---

@_retry_on_locked()
def log_action(user_id: int, action: str, target_type: str = None, target_id: int = None, details: str = None, db_path: str = DB_FILE, conn=None):
    """Log system actions for auditing."""
    if conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO audit_log (user_id, action, target_type, target_id, details)
            VALUES (?, ?, ?, ?, ?)
        """, (user_id, action, target_type, target_id, details))
        return

    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO audit_log (user_id, action, target_type, target_id, details)
            VALUES (?, ?, ?, ?, ?)
        """, (user_id, action, target_type, target_id, details))

# --- ML Baseline (Partial) ---

@_retry_on_locked()
def update_baseline(computer: str, event_type: str, average_count: float, peak_count: int, db_path: str = DB_FILE):
    """Update baseline statistics for an event type."""
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO event_baseline (computer, event_type, average_count, peak_count, last_updated)
            VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
            ON CONFLICT(computer, event_type) DO UPDATE SET
                average_count = excluded.average_count,
                peak_count = excluded.peak_count,
                last_updated = CURRENT_TIMESTAMP
        """, (computer, event_type, average_count, peak_count))


# =====================================================================
# v1.2 additions: analytics, settings, audit, bulk triage, scan tracking
# =====================================================================

VALID_STATUSES = ('new', 'in_progress', 'closed', 'false_positive')


def get_dashboard_data(db_path: str = DB_FILE, timeline_days: int = 30) -> Dict[str, Any]:
    """Aggregates everything the dashboard needs in one call (also used for auto-refresh)."""
    stats = get_stats(db_path)
    with get_connection(db_path) as conn:
        c = conn.cursor()

        c.execute("SELECT status, COUNT(*) AS n FROM alerts GROUP BY status")
        by_status = {r['status'] or 'new': r['n'] for r in c.fetchall()}

        c.execute("SELECT COUNT(DISTINCT computer) AS n, ROUND(AVG(score), 1) AS avg_score, "
                  "ROUND(AVG(anomaly_score), 2) AS avg_anomaly FROM alerts")
        row = c.fetchone()
        hosts, avg_score, avg_anomaly = row['n'], row['avg_score'] or 0, row['avg_anomaly'] or 0

        c.execute("""
            SELECT computer, COUNT(*) AS n,
                   SUM(CASE WHEN severity IN ('high','critical') THEN 1 ELSE 0 END) AS severe,
                   MAX(score) AS max_score
            FROM alerts GROUP BY computer ORDER BY severe DESC, n DESC LIMIT 6
        """)
        top_hosts = [dict(r) for r in c.fetchall()]

        # Timeline: most recent N days that actually contain detections (by ingest time)
        c.execute("""
            SELECT substr(created_at, 1, 10) AS day, severity, COUNT(*) AS n
            FROM alerts
            WHERE substr(created_at, 1, 10) IN (
                SELECT DISTINCT substr(created_at, 1, 10) FROM alerts ORDER BY 1 DESC LIMIT ?
            )
            GROUP BY day, severity ORDER BY day
        """, (timeline_days,))
        days: Dict[str, Dict[str, int]] = {}
        for r in c.fetchall():
            d = days.setdefault(r['day'], {'critical': 0, 'high': 0, 'medium': 0, 'low': 0})
            d[r['severity'] if r['severity'] in d else 'low'] += r['n']
        timeline = [{'day': k, **v} for k, v in sorted(days.items())]

        c.execute("SELECT mitre_tactic, COUNT(*) AS n FROM alerts GROUP BY mitre_tactic ORDER BY n DESC")
        by_tactic = [(r['mitre_tactic'] or 'unclassified', r['n']) for r in c.fetchall()]

        c.execute("SELECT mitre_technique, COUNT(*) AS n FROM alerts WHERE mitre_technique != '' "
                  "GROUP BY mitre_technique ORDER BY n DESC LIMIT 6")
        top_techniques = [(r['mitre_technique'], r['n']) for r in c.fetchall()]

        c.execute("SELECT COUNT(*) AS n FROM correlation_alerts WHERE status != 'closed' AND status != 'resolved'")
        open_incidents = c.fetchone()['n']

    sev = stats['alerts_by_severity']
    open_alerts = by_status.get('new', 0) + by_status.get('in_progress', 0)
    return {
        **stats,
        'by_status': by_status,
        'open_alerts': open_alerts,
        'critical_high': sev.get('critical', 0) + sev.get('high', 0),
        'hosts': hosts,
        'avg_score': avg_score,
        'avg_anomaly': avg_anomaly,
        'top_hosts': top_hosts,
        'timeline': timeline,
        'by_tactic': by_tactic,
        'top_techniques': top_techniques,
        'open_incidents': open_incidents,
    }


def get_mitre_counts(db_path: str = DB_FILE) -> Dict[str, Dict[str, Any]]:
    """Alert counts and max severity per MITRE technique (for the ATT&CK matrix)."""
    rank = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1}
    out: Dict[str, Dict[str, Any]] = {}
    with get_connection(db_path) as conn:
        c = conn.cursor()
        c.execute("SELECT mitre_technique AS t, severity, COUNT(*) AS n FROM alerts "
                  "WHERE mitre_technique != '' GROUP BY mitre_technique, severity")
        for r in c.fetchall():
            e = out.setdefault(r['t'], {'count': 0, 'max_sev': 'low'})
            e['count'] += r['n']
            if rank.get(r['severity'], 0) > rank.get(e['max_sev'], 0):
                e['max_sev'] = r['severity']
    return out


def get_related_alerts(alert: Dict[str, Any], limit: int = 8, db_path: str = DB_FILE) -> List[Dict[str, Any]]:
    """Other alerts on the same host, closest in event time first."""
    with get_connection(db_path) as conn:
        c = conn.cursor()
        c.execute(
            "SELECT id, timestamp, rule_name, severity, status, mitre_technique FROM alerts "
            "WHERE computer = ? AND id != ? ORDER BY ABS(julianday(replace(substr(timestamp,1,19),'T',' ')) - "
            "julianday(replace(substr(?,1,19),'T',' '))) ASC, id DESC LIMIT ?",
            (alert['computer'], alert['id'], alert['timestamp'], limit)
        )
        return [dict(r) for r in c.fetchall()]


def list_users(db_path: str = DB_FILE) -> List[Dict[str, Any]]:
    """All users without password hashes (used for assignment dropdowns and user admin)."""
    with get_connection(db_path) as conn:
        c = conn.cursor()
        c.execute("SELECT id, username, role, created_at FROM users ORDER BY username COLLATE NOCASE")
        return [dict(r) for r in c.fetchall()]


@_retry_on_locked()
def unassign_alert(alert_id: int, user_id: int = None, db_path: str = DB_FILE) -> bool:
    """Clears the analyst assignment for an alert."""
    with get_connection(db_path) as conn:
        conn.execute("UPDATE alerts SET assigned_to = NULL WHERE id = ?", (alert_id,))
        log_action(user_id, 'unassign_alert', 'alert', alert_id, "Alert unassigned", db_path, conn=conn)
        return True


@_retry_on_locked()
def bulk_update_status(alert_ids: List[int], status: str, user_id: int = None, db_path: str = DB_FILE) -> int:
    """Sets the status for many alerts at once. Returns the number of rows changed."""
    if status not in VALID_STATUSES or not alert_ids:
        return 0
    with get_connection(db_path) as conn:
        c = conn.cursor()
        marks = ",".join("?" * len(alert_ids))
        c.execute(f"UPDATE alerts SET status = ? WHERE id IN ({marks})", [status] + list(alert_ids))
        changed = c.rowcount
        log_action(user_id, 'bulk_status', 'alert', None, f"{changed} alerts -> {status}", db_path, conn=conn)
        return changed


@_retry_on_locked()
def delete_alert_comment(comment_id: int, db_path: str = DB_FILE) -> bool:
    with get_connection(db_path) as conn:
        conn.execute("DELETE FROM alert_comments WHERE id = ?", (comment_id,))
        return True


def get_alert_history(alert_id: int, limit: int = 30, db_path: str = DB_FILE) -> List[Dict[str, Any]]:
    """Audit-log entries (status changes, assignment, notes) for one alert."""
    with get_connection(db_path) as conn:
        c = conn.cursor()
        c.execute("""
            SELECT a.*, u.username FROM audit_log a LEFT JOIN users u ON a.user_id = u.id
            WHERE a.target_type = 'alert' AND a.target_id = ? ORDER BY a.created_at DESC, a.id DESC LIMIT ?
        """, (alert_id, limit))
        return [dict(r) for r in c.fetchall()]


def get_audit_log(limit: int = 100, offset: int = 0, action: str = '', db_path: str = DB_FILE) -> List[Dict[str, Any]]:
    with get_connection(db_path) as conn:
        c = conn.cursor()
        q = "SELECT a.*, u.username FROM audit_log a LEFT JOIN users u ON a.user_id = u.id"
        params: list = []
        if action:
            q += " WHERE a.action = ?"
            params.append(action)
        q += " ORDER BY a.created_at DESC, a.id DESC LIMIT ? OFFSET ?"
        c.execute(q, params + [limit, offset])
        return [dict(r) for r in c.fetchall()]


def get_audit_count(action: str = '', db_path: str = DB_FILE) -> int:
    with get_connection(db_path) as conn:
        c = conn.cursor()
        if action:
            c.execute("SELECT COUNT(*) AS n FROM audit_log WHERE action = ?", (action,))
        else:
            c.execute("SELECT COUNT(*) AS n FROM audit_log")
        return c.fetchone()['n']


def get_audit_actions(db_path: str = DB_FILE) -> List[str]:
    with get_connection(db_path) as conn:
        c = conn.cursor()
        c.execute("SELECT DISTINCT action FROM audit_log ORDER BY action")
        return [r['action'] for r in c.fetchall()]


# --- Settings ---

def get_settings(db_path: str = DB_FILE) -> Dict[str, str]:
    with get_connection(db_path) as conn:
        c = conn.cursor()
        c.execute("SELECT key, value FROM settings")
        return {r['key']: r['value'] for r in c.fetchall()}


def get_setting(key: str, default: Any = None, db_path: str = DB_FILE) -> Any:
    try:
        with get_connection(db_path) as conn:
            row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
            return row['value'] if row and row['value'] is not None else default
    except sqlite3.Error:
        return default


@_retry_on_locked()
def set_settings(values: Dict[str, Any], db_path: str = DB_FILE) -> None:
    with get_connection(db_path) as conn:
        for k, v in values.items():
            conn.execute(
                "INSERT INTO settings (key, value, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP",
                (k, str(v))
            )


# --- Scan tracking ---

def is_file_processed(path: str, size: int, mtime: float, db_path: str = DB_FILE) -> bool:
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT 1 FROM processed_files WHERE path = ? AND size = ? AND mtime = ?",
                           (path, size, mtime)).fetchone()
        return row is not None


@_retry_on_locked()
def mark_file_processed(path: str, size: int, mtime: float, events: int = 0, alerts: int = 0, db_path: str = DB_FILE) -> None:
    with get_connection(db_path) as conn:
        conn.execute("INSERT OR REPLACE INTO processed_files (path, size, mtime, events, alerts) VALUES (?, ?, ?, ?, ?)",
                     (path, size, mtime, events, alerts))


def list_processed_files(limit: int = 20, db_path: str = DB_FILE) -> List[Dict[str, Any]]:
    with get_connection(db_path) as conn:
        c = conn.cursor()
        c.execute("SELECT * FROM processed_files ORDER BY processed_at DESC LIMIT ?", (limit,))
        return [dict(r) for r in c.fetchall()]


@_retry_on_locked()
def backfill_alert_tactics(rule_tactics: Dict[str, str], db_path: str = DB_FILE) -> int:
    """Fills mitre_tactic for older alerts from rule metadata (rule title -> tactic slug)."""
    import mitre
    changed = 0
    with get_connection(db_path) as conn:
        c = conn.cursor()
        c.execute("SELECT id, rule_name, mitre_technique FROM alerts WHERE mitre_tactic IS NULL OR mitre_tactic = ''")
        for r in c.fetchall():
            tactic = rule_tactics.get(r['rule_name']) or mitre.tactic_for(r['mitre_technique'])
            if tactic:
                conn.execute("UPDATE alerts SET mitre_tactic = ? WHERE id = ?", (tactic, r['id']))
                changed += 1
    return changed


# --- Correlation extras ---

def correlation_exists(group_key: str, db_path: str = DB_FILE) -> bool:
    with get_connection(db_path) as conn:
        return conn.execute("SELECT 1 FROM correlation_alerts WHERE group_key = ?", (group_key,)).fetchone() is not None


def count_correlations(db_path: str = DB_FILE, status: str = None) -> int:
    with get_connection(db_path) as conn:
        if status:
            return conn.execute("SELECT COUNT(*) AS n FROM correlation_alerts WHERE status = ?", (status,)).fetchone()['n']
        return conn.execute("SELECT COUNT(*) AS n FROM correlation_alerts").fetchone()['n']


@_retry_on_locked()
def clear_notifications(user_id: int, db_path: str = DB_FILE) -> None:
    with get_connection(db_path) as conn:
        conn.execute("DELETE FROM notifications WHERE user_id = ? OR user_id IS NULL", (user_id,))


@_retry_on_locked()
def update_correlation_content(group_key: str, data: Dict[str, Any], db_path: str = DB_FILE) -> bool:
    """Refreshes an existing correlation (same group_key) with newly matched alerts."""
    with get_connection(db_path) as conn:
        conn.execute("""
            UPDATE correlation_alerts SET description = ?, severity = ?, start_time = ?, end_time = ?,
                contributing_alert_ids = ?, correlation_name = ?
            WHERE group_key = ?
        """, (data['description'], data['severity'], data['start_time'], data['end_time'],
              data['contributing_alert_ids'], data['correlation_name'], group_key))
        return True


def get_incidents_for_alert(alert_id: int, db_path: str = DB_FILE) -> List[Dict[str, Any]]:
    """Incidents (correlations) that include the given alert."""
    out = []
    with get_connection(db_path) as conn:
        rows = conn.execute("SELECT id, correlation_name, severity, contributing_alert_ids FROM correlation_alerts "
                            "WHERE contributing_alert_ids LIKE ?", (f'%{alert_id}%',)).fetchall()
    for r in rows:
        try:
            if alert_id in json.loads(r['contributing_alert_ids'] or '[]'):
                out.append({'id': r['id'], 'correlation_name': r['correlation_name'], 'severity': r['severity']})
        except ValueError:
            continue
    return out
