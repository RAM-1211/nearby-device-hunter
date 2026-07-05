"""
Nearby Device Hunter v9.11 - Database Layer
------------------------------------------------------------------
Dual-backend: uses Postgres when a DATABASE_URL env var is present
(e.g. on Render, pointed at a Render Postgres instance), and falls
back to a local SQLite file otherwise (e.g. running on your own
machine with no DATABASE_URL set).

WHY THIS CHANGE WAS NEEDED
--------------------------
On Render's free tier, the web service's filesystem is EPHEMERAL:
it is wiped and rebuilt from the repo on every deploy, restart, or
free-tier spin-down after inactivity. A local SQLite file therefore
gets deleted and recreated empty over and over, which is why users,
scans, and devices kept disappearing and the admin page always
looked empty. Render Postgres has its own separate, persistent
storage that survives all of that, so switching to it (only when
DATABASE_URL is present) fixes the data-loss problem without
touching any of your model/controller code, since those already
use %s-style placeholders.

There is no "crack progress", "compromise", or exploitation state in
this schema. This tool records what is observed on air/wire — it does
not attempt to gain access to anything.
"""
import os

DATABASE_URL = os.getenv("DATABASE_URL")
USE_POSTGRES = bool(DATABASE_URL)

if USE_POSTGRES:
    import psycopg2
    import psycopg2.extras

    # Render's DATABASE_URL sometimes starts with postgres:// ; psycopg2
    # wants postgresql:// in newer setups. Normalize just in case.
    if DATABASE_URL.startswith("postgres://"):
        DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)

else:
    import sqlite3
    DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'device_hunter.db')


def get_connection():
    if USE_POSTGRES:
        conn = psycopg2.connect(DATABASE_URL, cursor_factory=psycopg2.extras.RealDictCursor)
        return conn
    else:
        conn = sqlite3.connect(DB_PATH, check_same_thread=False)
        conn.row_factory = lambda cur, row: {col[0]: val for col, val in zip(cur.description, row)}
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn


def init_db():
    conn = get_connection()
    c = conn.cursor()

    if USE_POSTGRES:
        c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            role TEXT DEFAULT 'USER',
            api_key TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        """)
        c.execute("""
        CREATE TABLE IF NOT EXISTS scan_sessions (
            id SERIAL PRIMARY KEY,
            user_id INTEGER REFERENCES users(id),
            engines TEXT,
            scope_note TEXT,
            status TEXT DEFAULT 'RUNNING',
            devices_found INTEGER DEFAULT 0,
            started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            ended_at TIMESTAMP
        );
        """)
        c.execute("""
        CREATE TABLE IF NOT EXISTS devices (
            id SERIAL PRIMARY KEY,
            device_key TEXT NOT NULL,
            protocol TEXT NOT NULL,
            ip_address TEXT,
            hostname TEXT,
            vendor TEXT,
            signal_strength INTEGER,
            payload TEXT,
            first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_session_id INTEGER REFERENCES scan_sessions(id),
            UNIQUE(device_key, protocol)
        );
        """)
        c.execute("""
        CREATE TABLE IF NOT EXISTS scan_logs (
            id SERIAL PRIMARY KEY,
            session_id INTEGER REFERENCES scan_sessions(id),
            level TEXT DEFAULT 'INFO',
            engine TEXT,
            message TEXT,
            logged_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        """)
        c.execute("""
        CREATE TABLE IF NOT EXISTS services (
            id SERIAL PRIMARY KEY,
            device_id INTEGER REFERENCES devices(id),
            session_id INTEGER,
            port INTEGER,
            proto TEXT DEFAULT 'tcp',
            state TEXT,
            service_name TEXT,
            product TEXT,
            version TEXT,
            scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        """)
        c.execute("CREATE INDEX IF NOT EXISTS idx_devices_key ON devices(device_key);")
        c.execute("CREATE INDEX IF NOT EXISTS idx_services_device ON services(device_id);")
        conn.commit()
    else:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            role TEXT DEFAULT 'USER',
            api_key TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS scan_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            engines TEXT,
            scope_note TEXT,
            status TEXT DEFAULT 'RUNNING',
            devices_found INTEGER DEFAULT 0,
            started_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            ended_at DATETIME,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_key TEXT NOT NULL,
            protocol TEXT NOT NULL,
            ip_address TEXT,
            hostname TEXT,
            vendor TEXT,
            signal_strength INTEGER,
            payload TEXT,
            first_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
            last_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
            last_session_id INTEGER,
            UNIQUE(device_key, protocol),
            FOREIGN KEY(last_session_id) REFERENCES scan_sessions(id)
        );

        CREATE TABLE IF NOT EXISTS scan_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id INTEGER,
            level TEXT DEFAULT 'INFO',
            engine TEXT,
            message TEXT,
            logged_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(session_id) REFERENCES scan_sessions(id)
        );

        CREATE TABLE IF NOT EXISTS services (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id INTEGER,
            session_id INTEGER,
            port INTEGER,
            proto TEXT DEFAULT 'tcp',
            state TEXT,
            service_name TEXT,
            product TEXT,
            version TEXT,
            scanned_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(device_id) REFERENCES devices(id)
        );

        CREATE INDEX IF NOT EXISTS idx_devices_key ON devices(device_key);
        CREATE INDEX IF NOT EXISTS idx_services_device ON services(device_id);
        """)
        conn.commit()

    conn.close()


def execute_query(sql, params=None, fetch=True):
    """
    Runs a query. For INSERTs when fetch=False, returns the new row's id
    (matching the old sqlite lastrowid behavior) by appending RETURNING id
    on Postgres, since psycopg2 has no lastrowid equivalent.
    """
    conn = get_connection()
    try:
        if USE_POSTGRES:
            c = conn.cursor()
            is_insert = sql.strip().upper().startswith("INSERT")
            if is_insert and fetch is False and "RETURNING" not in sql.upper():
                sql = sql.rstrip().rstrip(';') + " RETURNING id"
            c.execute(sql, params or ())
            if fetch:
                rows = c.fetchall()
                conn.commit()
                return [dict(r) for r in rows]
            else:
                if is_insert:
                    new_id = c.fetchone()['id']
                    conn.commit()
                    return new_id
                conn.commit()
                return c.rowcount
        else:
            sql = sql.replace('%s', '?')
            with conn:
                c = conn.execute(sql, params or ())
                if fetch:
                    return c.fetchall()
                return c.lastrowid
    finally:
        conn.close()


def execute_one(sql, params=None):
    conn = get_connection()
    try:
        if USE_POSTGRES:
            c = conn.cursor()
            c.execute(sql, params or ())
            row = c.fetchone()
            conn.commit()
            return dict(row) if row else None
        else:
            sql = sql.replace('%s', '?')
            c = conn.execute(sql, params or ())
            return c.fetchone()
    finally:
        conn.close()
