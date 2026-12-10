from datetime import datetime, timedelta
import hashlib
import sqlite3

def parse_time(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))

def detect_bruteforce_then_success(conn: sqlite3.Connection):
    # Only Linux SSH authentication events are in scope for this Day 1 rule.
    rows = conn.execute(
        """SELECT * FROM events
           WHERE source_type = 'linux'
             AND event_type IN ('ssh_failed', 'ssh_success')
           ORDER BY timestamp ASC"""
    ).fetchall()

    groups = {}
    for row in rows:
        key = (row["username"] or "", row["source_ip"] or "")
        groups.setdefault(key, []).append(row)

    created = 0
    for (username, source_ip), events in groups.items():
        if not username or not source_ip:
            continue
        failures = []
        for event in events:
            event_time = parse_time(event["timestamp"])
            if event["event_type"] == "ssh_failed":
                failures = [f for f in failures
                            if event_time - parse_time(f["timestamp"]) <= timedelta(minutes=10)]
                failures.append(event)
                continue

            if event["event_type"] == "ssh_success":
                recent = [f for f in failures
                          if timedelta(0) <= event_time - parse_time(f["timestamp"]) <= timedelta(minutes=10)]
                if len(recent) >= 5:
                    evidence = recent + [event]
                    evidence_ids = [item["id"] for item in evidence]
                    stable_key = f"bruteforce|{username}|{source_ip}|{evidence_ids[0]}|{event['id']}"
                    alert_uid = hashlib.sha256(stable_key.encode()).hexdigest()[:24]
                    existing = conn.execute(
                        "SELECT id FROM alerts WHERE alert_uid = ?", (alert_uid,)
                    ).fetchone()
                    if existing:
                        continue
                    cursor = conn.execute(
                        """INSERT INTO alerts
                           (alert_uid, rule_id, title, severity, summary, created_at)
                           VALUES (?, ?, ?, ?, ?, ?)""",
                        (alert_uid, "LINUX-SSH-001",
                         "SSH brute force followed by successful login", "high",
                         f"{len(recent)} failed SSH logins followed by a successful login for "
                         f"{username} from {source_ip}. Human review is required.",
                         event["timestamp"])
                    )
                    alert_id = cursor.lastrowid
                    conn.executemany(
                        "INSERT INTO alert_events(alert_id, event_id) VALUES (?, ?)",
                        [(alert_id, event_id) for event_id in evidence_ids]
                    )
                    conn.execute(
                        "INSERT INTO cases(alert_id, created_at) VALUES (?, ?)",
                        (alert_id, event["timestamp"])
                    )
                    created += 1
                # A successful login ends the current burst for this simple rule.
                failures = []
    return created
