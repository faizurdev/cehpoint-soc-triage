import sqlite3
import json

DB_PATH = "data/soc_triage.db"

connection = sqlite3.connect(DB_PATH)
connection.row_factory = sqlite3.Row

query = """
SELECT event_uid, host, process_name, raw_json
FROM events
WHERE process_name = 'powershell.exe'
"""

results = connection.execute(query).fetchall()

for row in results:
    event = json.loads(row["raw_json"])

    print("\nPROCESS INFORMATION")
    print("-------------------")
    print("Event UID:", row["event_uid"])
    print("Host:", row["host"])
    print("Process:", row["process_name"])
    print("Process ID:", event.get("process_id"))
    print("Parent Process ID:", event.get("parent_process_id"))
    print("Parent Process:", event.get("parent_process_name"))
    print("Command Line:", event.get("command_line"))

connection.close()