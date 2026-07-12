"""
Nearby Device Hunter v9.11 - Database Layer (SQLite)
------------------------------------------------------------------
Legitimate network asset-inventory schema. Devices are indexed by a
unique physical identifier (MAC address, BLE UUID, or NFC UID) and
tracked with first_seen / last_seen timestamps, exactly like a real
NAC (Network Access Control) or CMDB asset table.

There is no "crack progress", "compromise", or exploitation state in
this schema. This tool records what is observed on air/wire — it does
not attempt to gain access to anything.
"""
import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'device_hunter.db')


def _dict_factory(cursor, row):
    return {col[0]: val for col, val in zip(cursor.description, row)}


def get_connection():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = _dict_factory
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db():
    conn = get_connection()
    c = conn.cursor()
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

    -- One row per scan run. scope_note records what the operator
    -- declared they were authorized to scan (self-attested, shown in UI).
    CREATE TABLE IF NOT EXISTS scan_sessions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        engines TEXT,                     -- comma list: ARP,NMAP,WIFI,BLUETOOTH
        scope_note TEXT,
        status TEXT DEFAULT 'RUNNING',    -- RUNNING | COMPLETE | FAILED
        devices_found INTEGER DEFAULT 0,
        started_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        ended_at DATETIME,
        FOREIGN KEY(user_id) REFERENCES users(id)
    );

    -- Unified asset table. device_key is the unique physical identifier
    -- (MAC / BLE UUID / NFC UID) used to upsert-on-conflict so the same
    -- physical device is tracked across scans rather than duplicated.
    CREATE TABLE IF NOT EXISTS devices (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        device_key TEXT NOT NULL,         -- MAC / UUID / hardware ID
        protocol TEXT NOT NULL,           -- WIFI_AP | WIFI_CLIENT | LAN | BLUETOOTH
        ip_address TEXT,
        hostname TEXT,
        vendor TEXT,                      -- resolved from OUI, if known
        signal_strength INTEGER,          -- RSSI in dBm, NULL if not applicable
        payload TEXT,                     -- JSON: SSID, channel, open ports, etc.
        os_guess TEXT,                    -- best-effort OS guess (TTL heuristic or nmap -O)
        os_guess_method TEXT,             -- 'ttl' | 'nmap-O' | NULL
        device_type TEXT,                 -- heuristic classification: printer/router/phone/etc.
        uptime_seconds INTEGER,           -- rough estimate from TCP timestamp option, NULL if unknown
        first_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
        last_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
        last_session_id INTEGER,
        UNIQUE(device_key, protocol),
        FOREIGN KEY(last_session_id) REFERENCES scan_sessions(id)
    );

    -- One row per observation of a device's signal strength, so the
    -- dashboard can chart RSSI over time instead of only showing "now".
    CREATE TABLE IF NOT EXISTS signal_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        device_id INTEGER NOT NULL,
        signal_strength INTEGER,
        recorded_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(device_id) REFERENCES devices(id)
    );

    -- Change/alert log: new device joined, IP changed, device reappeared
    -- after being absent. Intrusion-style awareness without any exploit
    -- or "compromise" state - just an observed change worth flagging.
    CREATE TABLE IF NOT EXISTS device_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        device_id INTEGER,
        device_key TEXT,
        event_type TEXT NOT NULL,         -- NEW_DEVICE | IP_CHANGED | REAPPEARED
        details TEXT,                     -- human-readable summary
        occurred_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        acknowledged INTEGER DEFAULT 0,
        FOREIGN KEY(device_id) REFERENCES devices(id)
    );

    CREATE TABLE IF NOT EXISTS scan_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id INTEGER,
        level TEXT DEFAULT 'INFO',        -- INFO | WARN | ERROR
        engine TEXT,
        message TEXT,
        logged_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(session_id) REFERENCES scan_sessions(id)
    );

    -- Real nmap -sV service-banner results per device, no exploit metadata.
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
    CREATE INDEX IF NOT EXISTS idx_signal_history_device ON signal_history(device_id);
    CREATE INDEX IF NOT EXISTS idx_device_events_device ON device_events(device_id);
    """)
    conn.commit()

    # Migration: existing DBs created before this version won't have these
    # columns on the devices table (CREATE TABLE IF NOT EXISTS doesn't
    # retrofit an already-existing table). Add them if missing.
    existing_cols = {row['name'] for row in conn.execute("PRAGMA table_info(devices)")}
    migrations = {
        'os_guess': "ALTER TABLE devices ADD COLUMN os_guess TEXT",
        'os_guess_method': "ALTER TABLE devices ADD COLUMN os_guess_method TEXT",
        'device_type': "ALTER TABLE devices ADD COLUMN device_type TEXT",
        'uptime_seconds': "ALTER TABLE devices ADD COLUMN uptime_seconds INTEGER",
    }
    for col, ddl in migrations.items():
        if col not in existing_cols:
            conn.execute(ddl)
    conn.commit()
    conn.close()


def execute_query(sql, params=None, fetch=True):
    sql = sql.replace('%s', '?')
    conn = get_connection()
    try:
        with conn:
            c = conn.execute(sql, params or ())
            if fetch:
                return c.fetchall()
            return c.lastrowid
    finally:
        conn.close()


def execute_one(sql, params=None):
    sql = sql.replace('%s', '?')
    conn = get_connection()
    try:
        c = conn.execute(sql, params or ())
        return c.fetchone()
    finally:
        conn.close()
