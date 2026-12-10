import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.db import connect, init_db
from app.detection import detect_bruteforce_then_success


def main():
    parser = argparse.ArgumentParser(
        description="Ingest normalized JSONL security events."
    )
    parser.add_argument("--input", required=True)
    args = parser.parse_args()

    source_path = str(Path(args.input).resolve())

    init_db()

    inserted = 0
    updated = 0

    with connect() as conn:

        conn.execute(
            """
            INSERT OR IGNORE INTO sources
            (source_path, source_type, ingested_at)
            VALUES (?, ?, ?)
            """,
            (
                source_path,
                "mixed_jsonl",
                datetime.now(timezone.utc).isoformat()
            )
        )

        source_id = conn.execute(
            "SELECT id FROM sources WHERE source_path = ?",
            (source_path,)
        ).fetchone()["id"]

        with open(source_path, "r", encoding="utf-8") as f:

            for line_number, line in enumerate(f, start=1):

                if not line.strip():
                    continue

                try:
                    event = json.loads(line)

                    required = [
                        "event_uid",
                        "timestamp",
                        "source_type",
                        "host",
                        "event_type",
                        "message"
                    ]

                    missing = [
                        key for key in required
                        if key not in event
                    ]

                    if missing:
                        raise ValueError(
                            f"Missing required fields: {', '.join(missing)}"
                        )

                    raw_json = json.dumps(
                        event,
                        ensure_ascii=False
                    )

                    existing = conn.execute(
                        "SELECT id FROM events WHERE event_uid = ?",
                        (event["event_uid"],)
                    ).fetchone()

                    if existing:

                        # Refresh existing event data, including raw_json.
                        conn.execute(
                            """
                            UPDATE events
                            SET source_id = ?,
                                line_number = ?,
                                timestamp = ?,
                                source_type = ?,
                                host = ?,
                                event_type = ?,
                                username = ?,
                                source_ip = ?,
                                process_name = ?,
                                message = ?,
                                raw_json = ?
                            WHERE event_uid = ?
                            """,
                            (
                                source_id,
                                line_number,
                                event["timestamp"],
                                event["source_type"],
                                event["host"],
                                event["event_type"],
                                event.get("username"),
                                event.get("source_ip"),
                                event.get("process_name"),
                                event["message"],
                                raw_json,
                                event["event_uid"]
                            )
                        )

                        updated += 1

                    else:

                        conn.execute(
                            """
                            INSERT INTO events (
                                event_uid,
                                source_id,
                                line_number,
                                timestamp,
                                source_type,
                                host,
                                event_type,
                                username,
                                source_ip,
                                process_name,
                                message,
                                raw_json
                            )
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                event["event_uid"],
                                source_id,
                                line_number,
                                event["timestamp"],
                                event["source_type"],
                                event["host"],
                                event["event_type"],
                                event.get("username"),
                                event.get("source_ip"),
                                event.get("process_name"),
                                event["message"],
                                raw_json
                            )
                        )

                        inserted += 1

                except Exception as exc:

                    raise RuntimeError(
                        f"Invalid event at line {line_number}: {exc}"
                    ) from exc

        total = conn.execute(
            """
            SELECT COUNT(*) AS n
            FROM events
            WHERE source_id = ?
            """,
            (source_id,)
        ).fetchone()["n"]

        conn.execute(
            "UPDATE sources SET event_count = ? WHERE id = ?",
            (total, source_id)
        )

        alerts_created = detect_bruteforce_then_success(conn)

    print(f"Inserted: {inserted:,} new events.")
    print(f"Updated: {updated:,} existing events.")
    print(f"Total events for this source: {total:,}.")
    print(
        f"Created {alerts_created} new brute-force-then-success alert(s)."
    )


if __name__ == "__main__":
    main()