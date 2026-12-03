import sqlite3
conn = sqlite3.connect("msoc.db")
conn.execute("PRAGMA foreign_keys = ON")
with conn:
    conn.execute("""
        CREATE TABLE IF NOT EXISTS imports (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            file         TEXT    NOT NULL,
            file_sha256  TEXT    NOT NULL,
            source       TEXT    NOT NULL CHECK (source IN ('ssh', 'http')),
            imported_at  TEXT    NOT NULL,
            accepted     INTEGER NOT NULL DEFAULT 0,
            rejected     INTEGER NOT NULL DEFAULT 0,
            result       TEXT    NOT NULL
    )"""
    )
    conn.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            import_id    INTEGER NOT NULL REFERENCES imports(id),
            timestamp    TEXT    NOT NULL,
            source       TEXT    NOT NULL CHECK (source IN ('ssh', 'http')),
            file         TEXT    NOT NULL,
            line_number  INTEGER NOT NULL,
            ip           TEXT,
            type         TEXT    NOT NULL,
            severity     TEXT    NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'unknown')),
            status_code  INTEGER,
            summary      TEXT    NOT NULL,
            raw          TEXT    NOT NULL
    )"""
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ip ON events(ip)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_events_source ON events(source)")


conn.close()
print("done")