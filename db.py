"""WIR - local SQLite database (schema matches Figure 4.11)."""
import sqlite3
import time

import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS network_devices (
    device_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    device_name    TEXT,
    device_type    TEXT,
    ip_address     TEXT UNIQUE,
    mac_address    TEXT,
    interface_name TEXT,
    status         TEXT
);
CREATE TABLE IF NOT EXISTS traffic_records (
    traffic_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id          INTEGER REFERENCES network_devices(device_id),
    timestamp          REAL NOT NULL,
    source_ip          TEXT,
    destination_ip     TEXT,
    source_port        INTEGER,
    destination_port   INTEGER,
    transport_protocol TEXT,
    tcp_flags          TEXT,
    packet_size        INTEGER,
    interface_name     TEXT
);
CREATE INDEX IF NOT EXISTS idx_traffic_time ON traffic_records(timestamp);
CREATE TABLE IF NOT EXISTS alerts (
    alert_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_uid      TEXT UNIQUE NOT NULL,
    source_ip      TEXT NOT NULL,
    destination_ip TEXT,
    alert_type     TEXT NOT NULL,
    severity       TEXT NOT NULL,
    detection_rule TEXT,
    distinct_ports INTEGER,
    first_seen     REAL,
    last_seen      REAL,
    event_count    INTEGER,
    status         TEXT NOT NULL DEFAULT 'Open',
    created_at     REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS alert_traffic (
    alert_id   INTEGER NOT NULL REFERENCES alerts(alert_id) ON DELETE CASCADE,
    traffic_id INTEGER NOT NULL REFERENCES traffic_records(traffic_id) ON DELETE CASCADE,
    PRIMARY KEY (alert_id, traffic_id)
);
CREATE TABLE IF NOT EXISTS users (
    user_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'admin'
);
CREATE TABLE IF NOT EXISTS access_logs (
    log_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER REFERENCES users(user_id),
    username      TEXT,
    client_ip     TEXT,
    access_action TEXT,
    resource      TEXT,
    access_status TEXT,
    timestamp     REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS sync_records (
    sync_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    record_id     INTEGER UNIQUE NOT NULL REFERENCES alerts(alert_id) ON DELETE CASCADE,
    record_type   TEXT NOT NULL DEFAULT 'alert',
    sync_status   TEXT NOT NULL DEFAULT 'Pending',
    attempt_count INTEGER NOT NULL DEFAULT 0,
    last_attempt  REAL,
    synced_at     REAL,
    error_message TEXT
);
CREATE TABLE IF NOT EXISTS sync_state (
    id                INTEGER PRIMARY KEY CHECK (id = 1),
    last_success      REAL,
    last_attempt      REAL,
    last_error        TEXT,
    internet_ok       INTEGER
);
INSERT OR IGNORE INTO sync_state (id) VALUES (1);
"""


def connect():
    conn = sqlite3.connect(config.DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=30000")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init():
    with connect() as conn:
        conn.executescript(SCHEMA)


def cleanup(conn):
    """Delete records older than the retention periods (Table 4.11)."""
    now = time.time()
    day = 86400
    conn.execute("DELETE FROM traffic_records WHERE timestamp < ?", (now - config.TRAFFIC_RETENTION_DAYS * day,))
    conn.execute("DELETE FROM alerts WHERE last_seen < ?", (now - config.ALERT_RETENTION_DAYS * day,))
    conn.execute("DELETE FROM access_logs WHERE timestamp < ?", (now - config.LOG_RETENTION_DAYS * day,))
    conn.commit()


if __name__ == "__main__":
    init()
    with connect() as c:
        cleanup(c)
    print("Database ready:", config.DB_PATH)
