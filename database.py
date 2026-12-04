import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "security_system.db"


class DatabaseError(Exception):
    """Raised when a database operation fails."""
TABLES = {
    "users": """
        CREATE TABLE IF NOT EXISTS users (
            user_id          INTEGER PRIMARY KEY AUTOINCREMENT,
            username         TEXT    NOT NULL UNIQUE,
            password_hash    TEXT    NOT NULL,
            full_name        TEXT    NOT NULL,
            email            TEXT    UNIQUE,
            role             TEXT    CHECK (role IN ('Employee', 'Admin')),
            is_locked        INTEGER DEFAULT 0 CHECK (is_locked IN (0, 1)),
            failed_attempts  INTEGER DEFAULT 0 CHECK (failed_attempts >= 0),
            created_at       TEXT    NOT NULL,
            last_login_at    TEXT
        )
    """,
    "incidents": """
        CREATE TABLE IF NOT EXISTS incidents (
            incident_id       INTEGER PRIMARY KEY AUTOINCREMENT,
            reported_by       INTEGER,
            attack_type       TEXT    NOT NULL,
            description       TEXT    NOT NULL,
            impact_level      TEXT    CHECK (impact_level IN ('Low', 'Medium', 'High')),
            priority          TEXT    CHECK (priority IN ('Low', 'Medium', 'High')),
            status            TEXT    CHECK (status IN ('Pending', 'In Progress', 'Resolved')),
            source            TEXT    CHECK (source IN ('Employee', 'System')),
            recommendation    TEXT,
            created_at        TEXT    NOT NULL,
            resolved_at       TEXT,
            resolution_notes  TEXT,
            resolved_by       INTEGER,
            FOREIGN KEY (reported_by) REFERENCES users (user_id)
                ON DELETE RESTRICT ON UPDATE RESTRICT,
            FOREIGN KEY (resolved_by) REFERENCES users (user_id)
                ON DELETE RESTRICT ON UPDATE RESTRICT
        )
    """,
    "incident_history": """
        CREATE TABLE IF NOT EXISTS incident_history (
            history_id   INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id  INTEGER NOT NULL,
            changed_by   INTEGER,
            old_status   TEXT    CHECK (old_status IN ('Pending', 'In Progress', 'Resolved')),
            new_status   TEXT    NOT NULL
                         CHECK (new_status IN ('Pending', 'In Progress', 'Resolved')),
            change_note  TEXT,
            changed_at   TEXT    NOT NULL,
            FOREIGN KEY (incident_id) REFERENCES incidents (incident_id)
                ON DELETE RESTRICT ON UPDATE RESTRICT,
            FOREIGN KEY (changed_by) REFERENCES users (user_id)
                ON DELETE RESTRICT ON UPDATE RESTRICT
        )
    """,
    "incident_comments": """
        CREATE TABLE IF NOT EXISTS incident_comments (
            comment_id    INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id   INTEGER NOT NULL,
            admin_id      INTEGER NOT NULL,
            comment_text  TEXT    NOT NULL,
            created_at    TEXT    NOT NULL,
            FOREIGN KEY (incident_id) REFERENCES incidents (incident_id)
                ON DELETE RESTRICT ON UPDATE RESTRICT,
            FOREIGN KEY (admin_id) REFERENCES users (user_id)
                ON DELETE RESTRICT ON UPDATE RESTRICT
        )
    """,
    "login_attempts": """
        CREATE TABLE IF NOT EXISTS login_attempts (
            attempt_id          INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id             INTEGER,
            attempted_username  TEXT    NOT NULL,
            is_successful       INTEGER CHECK (is_successful IN (0, 1)),
            failure_reason      TEXT,
            attempted_at        TEXT    NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (user_id)
                ON DELETE RESTRICT ON UPDATE RESTRICT
        )
    """,
    "password_requests": """
        CREATE TABLE IF NOT EXISTS password_requests (
            request_id    INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id       INTEGER NOT NULL,
            request_type  TEXT    CHECK (request_type IN ('Change', 'Reset')),
            reason        TEXT,
            status        TEXT    CHECK (status IN
                              ('Pending', 'Approved', 'Rejected', 'Completed')),
            reviewed_by   INTEGER,
            reviewed_at   TEXT,
            admin_note    TEXT,
            created_at    TEXT    NOT NULL,
            completed_at  TEXT,
            FOREIGN KEY (user_id) REFERENCES users (user_id)
                ON DELETE RESTRICT ON UPDATE RESTRICT,
            FOREIGN KEY (reviewed_by) REFERENCES users (user_id)
                ON DELETE RESTRICT ON UPDATE RESTRICT
        )
    """,
    "recovery_codes": """
        CREATE TABLE IF NOT EXISTS recovery_codes (
            recovery_id      INTEGER PRIMARY KEY AUTOINCREMENT,
            request_id       INTEGER NOT NULL,
            code_hash        TEXT    NOT NULL,
            expires_at       TEXT    NOT NULL,
            is_used          INTEGER DEFAULT 0 CHECK (is_used IN (0, 1)),
            failed_attempts  INTEGER DEFAULT 0 CHECK (failed_attempts >= 0),
            created_at       TEXT    NOT NULL,
            used_at          TEXT,
            FOREIGN KEY (request_id) REFERENCES password_requests (request_id)
                ON DELETE RESTRICT ON UPDATE RESTRICT
        )
    """,
    "security_audit_log": """
        CREATE TABLE IF NOT EXISTS security_audit_log (
            log_id          INTEGER PRIMARY KEY AUTOINCREMENT,
            actor_user_id   INTEGER,
            target_user_id  INTEGER,
            action_type     TEXT    NOT NULL,
            details         TEXT,
            created_at      TEXT    NOT NULL,
            FOREIGN KEY (actor_user_id) REFERENCES users (user_id)
                ON DELETE RESTRICT ON UPDATE RESTRICT,
            FOREIGN KEY (target_user_id) REFERENCES users (user_id)
                ON DELETE RESTRICT ON UPDATE RESTRICT
        )
    """,
}

# History and audit records are append-only.
APPEND_ONLY = {"incident_history": "history_id", "security_audit_log": "log_id"}


def _trigger_statements():
    for table, key in APPEND_ONLY.items():
        for event in ("UPDATE", "DELETE"):
            yield f"""
                CREATE TRIGGER IF NOT EXISTS trg_{table}_no_{event.lower()}
                BEFORE {event} ON {table}
                BEGIN
                    SELECT RAISE(ABORT, '{table} is append-only');
                END
            """
        # Blocks INSERT OR REPLACE from silently overwriting an existing row.
        yield f"""
            CREATE TRIGGER IF NOT EXISTS trg_{table}_no_replace
            BEFORE INSERT ON {table}
            WHEN EXISTS (SELECT 1 FROM {table} WHERE {key} = NEW.{key})
            BEGIN
                SELECT RAISE(ABORT, '{table} is append-only');
            END
        """


def utc_now():
    """Current UTC time as 'YYYY-MM-DD HH:MM:SS', the format SQLite understands."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def connect(db_path=DB_PATH):
    """Open a connection with foreign keys enabled. The caller must close it."""
    conn = None
    try:
        conn = sqlite3.connect(db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        if conn.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
            raise DatabaseError("Foreign key enforcement is not available.")
        return conn
    except sqlite3.Error as exc:
        if conn is not None:
            conn.close()
        raise DatabaseError(f"Could not open database: {exc}") from exc


@contextmanager
def get_connection(db_path=DB_PATH):
    """
    Transaction scope: commits on success, rolls back on any error,
    and always closes the connection.
    """
    conn = connect(db_path)
    try:
        yield conn
        conn.commit()
    except sqlite3.Error as exc:
        conn.rollback()
        raise DatabaseError(str(exc)) from exc
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_database(db_path=DB_PATH):
    """Create all tables and triggers. Safe to run repeatedly; keeps existing data."""
    with get_connection(db_path) as conn:
        conn.execute("BEGIN")
        for statement in TABLES.values():
            conn.execute(statement)
        for statement in _trigger_statements():
            conn.execute(statement)


def create_user(username, password_hash, full_name, email, role, db_path=DB_PATH):
    """
    Insert a user and return the new user_id.

    Takes an already-hashed password (see security_utils.hash_password); the
    database layer never sees or hashes plaintext passwords.
    """
    if not str(password_hash).startswith("scrypt$"):
        raise DatabaseError("password_hash must be a hash, not a plaintext password.")
    # Parameterized insert; UNIQUE / CHECK violations surface as DatabaseError.
    return execute(
        "INSERT INTO users (username, password_hash, full_name, email, role, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (username, password_hash, full_name, email, role, utc_now()),
        db_path,
    )[0]


def execute(query, params=(), db_path=DB_PATH):
    """Run one INSERT/UPDATE/DELETE. Returns (lastrowid, rowcount)."""
    with get_connection(db_path) as conn:
        cursor = conn.execute(query, params)
        return cursor.lastrowid, cursor.rowcount


def fetch_one(query, params=(), db_path=DB_PATH):
    """Return the first matching row as a dict, or None."""
    with get_connection(db_path) as conn:
        row = conn.execute(query, params).fetchone()
        return dict(row) if row else None


def fetch_all(query, params=(), db_path=DB_PATH):
    """Return all matching rows as a list of dicts."""
    with get_connection(db_path) as conn:
        return [dict(row) for row in conn.execute(query, params).fetchall()]
