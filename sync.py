"""WIR - cloud synchronization of alert summaries to Supabase (Table 4.11).

Only alert summaries are uploaded. Each upload is an upsert on alert_uid, so
retrying the same alert never creates a duplicate row in the cloud.
"""
import json
import socket
import sqlite3
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

import config
import db

FIELDS = ["alert_uid", "alert_type", "severity", "source_ip", "destination_ip",
          "distinct_ports", "event_count", "first_seen", "last_seen", "status"]


def internet_ok():
    try:
        socket.create_connection(("1.1.1.1", 443), timeout=2).close()
        return True
    except OSError:
        return False


def iso(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat() if ts else None


def run_once():
    """Try to upload every Pending alert. Returns a short status string."""
    env = config.load_env()
    url, key = env.get("SUPABASE_URL"), env.get("SUPABASE_KEY")
    now = time.time()
    online = internet_ok()
    with db.connect() as conn:
        conn.execute("UPDATE sync_state SET last_attempt=?, internet_ok=? WHERE id=1", (now, int(online)))
        if not url or not key:
            msg = "Supabase not configured (.env)"
            current = conn.execute("SELECT last_error FROM sync_state WHERE id=1").fetchone()
            if not current or current[0] != msg:
                conn.execute("UPDATE sync_state SET last_error=? WHERE id=1", (msg,))
            return "not configured"
        if not online:
            conn.execute("UPDATE sync_state SET last_error=? WHERE id=1", ("No internet connection",))
            return "offline"

        rows = conn.execute(
            "SELECT s.sync_id, a.* FROM sync_records s JOIN alerts a ON a.alert_id = s.record_id "
            "WHERE s.sync_status='Pending' AND s.attempt_count < ?", (config.SYNC_MAX_ATTEMPTS,)).fetchall()
        ok = failed = 0
        for r in rows:
            body = {f: r[f] for f in FIELDS}
            body["first_seen"], body["last_seen"] = iso(r["first_seen"]), iso(r["last_seen"])
            body["target_ip"] = body.pop("destination_ip")
            body["sensor_id"] = config.SENSOR_ID
            req = urllib.request.Request(
                f"{url.rstrip('/')}/rest/v1/{config.SUPABASE_TABLE}?on_conflict=alert_uid",
                data=json.dumps(body).encode(), method="POST",
                headers={"apikey": key, **({"Authorization": f"Bearer {key}"} if key.startswith("eyJ") else {}),
                         "Content-Type": "application/json",
                         "Prefer": "resolution=merge-duplicates,return=minimal"})
            try:
                urllib.request.urlopen(req, timeout=10).close()
                conn.execute("UPDATE sync_records SET sync_status='Synced', synced_at=?, last_attempt=?, "
                             "error_message=NULL, attempt_count=attempt_count+1 WHERE sync_id=?",
                             (time.time(), now, r["sync_id"]))
                ok += 1
            except (urllib.error.URLError, OSError) as e:
                msg = getattr(e, "read", lambda: b"")()
                msg = (msg.decode(errors="ignore") if msg else str(e))[:300]
                conn.execute("UPDATE sync_records SET attempt_count=attempt_count+1, last_attempt=?, "
                             "error_message=?, sync_status=CASE WHEN attempt_count+1>=? THEN 'Failed' "
                             "ELSE 'Pending' END WHERE sync_id=?",
                             (now, msg, config.SYNC_MAX_ATTEMPTS, r["sync_id"]))
                failed += 1
        if failed:
            conn.execute("UPDATE sync_state SET last_error=? WHERE id=1", (f"{failed} upload(s) failed",))
        else:
            conn.execute("UPDATE sync_state SET last_success=?, last_error=NULL WHERE id=1", (time.time(),))
        return f"{ok} synced, {failed} failed"


def retry_failed():
    with db.connect() as conn:
        conn.execute("UPDATE sync_records SET sync_status='Pending', attempt_count=0 WHERE sync_status='Failed'")


def loop():
    while True:
        try:
            run_once()
        except sqlite3.OperationalError as e:  # capture is writing; try again next cycle
            if "locked" in str(e):
                print("[SYNC] database busy (capture writing) - will retry next cycle")
            else:
                print("[SYNC] error:", e)
        except Exception as e:  # keep the background thread alive
            print("[SYNC] error:", e)
        time.sleep(config.SYNC_INTERVAL_SECONDS)


if __name__ == "__main__":
    db.init()
    print(run_once())
