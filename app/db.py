import os
import sqlite3
from pathlib import Path


DB_PATH = Path(os.getenv("SOC_DB_PATH", "data/soc_triage.db"))


SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS sources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_path TEXT NOT NULL UNIQUE,
    source_type TEXT NOT NULL,
    ingested_at TEXT NOT NULL,
    event_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_uid TEXT NOT NULL UNIQUE,
    source_id INTEGER NOT NULL REFERENCES sources(id),
    line_number INTEGER NOT NULL,
    timestamp TEXT NOT NULL,
    source_type TEXT NOT NULL,
    host TEXT NOT NULL,
    event_type TEXT NOT NULL,
    username TEXT,
    source_ip TEXT,
    process_name TEXT,
    message TEXT NOT NULL,
    raw_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_time
ON events(timestamp);

CREATE INDEX IF NOT EXISTS idx_events_user_ip
ON events(username, source_ip);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_uid TEXT NOT NULL UNIQUE,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    summary TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_events (
    alert_id INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    event_id INTEGER NOT NULL REFERENCES events(id),
    PRIMARY KEY(alert_id, event_id)
);

CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL UNIQUE REFERENCES alerts(id),
    status TEXT NOT NULL DEFAULT 'open',
    assigned_to TEXT,
    verdict TEXT NOT NULL DEFAULT 'untriaged',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER REFERENCES cases(id),
    status TEXT NOT NULL DEFAULT 'not_started',
    prompt TEXT,
    tool_trace TEXT,
    result TEXT,
    token_count INTEGER,
    duration_ms INTEGER,
    created_at TEXT NOT NULL
);
"""


def connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")

    return conn


def migrate_db(conn):
    """
    Apply database migrations safely.

    Existing records are preserved. Missing columns and tables
    are created without rebuilding existing tables.
    """

    # ------------------------------------------
    # CASE TABLE MIGRATIONS
    # ------------------------------------------

    case_columns = {
        row["name"]
        for row in conn.execute(
            "PRAGMA table_info(cases)"
        ).fetchall()
    }

    migrations = {
        "updated_at": "TEXT",
        "closed_at": "TEXT",
        "closure_reason": "TEXT",
    }

    for column, definition in migrations.items():
        if column not in case_columns:
            conn.execute(
                f"ALTER TABLE cases ADD COLUMN {column} {definition}"
            )

    # Populate updated_at for existing cases.
    conn.execute(
        """
        UPDATE cases
        SET updated_at = created_at
        WHERE updated_at IS NULL OR updated_at = ''
        """
    )

    # ------------------------------------------
    # CASE COMMENTS TABLE
    # ------------------------------------------

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS case_comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL
                REFERENCES cases(id) ON DELETE CASCADE,
            author TEXT NOT NULL,
            comment TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )

    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_case_comments_case_id
        ON case_comments(case_id)
        """
    )

    # ------------------------------------------
    # CASE AUDIT LOG TABLE
    # ------------------------------------------

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS case_audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL
                REFERENCES cases(id) ON DELETE CASCADE,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            old_value TEXT,
            new_value TEXT,
            details TEXT,
            created_at TEXT NOT NULL
        )
        """
    )

    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_case_audit_logs_case_id
        ON case_audit_logs(case_id)
        """
    )


def init_db():
    """
    Initialize the database and apply all migrations.

    Safe to call repeatedly during application startup.
    """

    with connect() as conn:
        conn.executescript(SCHEMA)
        migrate_db(conn)
