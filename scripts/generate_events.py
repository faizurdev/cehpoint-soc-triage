import argparse
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

USERS = ["alex", "sam", "morgan", "taylor", "jordan", "casey"]
HOSTS = [
    "office-linux-01",
    "office-linux-02",
    "office-win-01",
    "office-win-02"
]
IPS = ["192.0.2.10", "192.0.2.22", "198.51.100.14", "203.0.113.8"]


def iso(dt):
    return dt.astimezone(timezone.utc).isoformat(
        timespec="seconds"
    ).replace("+00:00", "Z")


def make_event(
    i,
    dt,
    source_type,
    host,
    event_type,
    username=None,
    source_ip=None,
    process_name=None,
    message="",
    process_id=None,
    parent_process_id=None,
    parent_process_name=None,
    command_line=None
):
    return {
        "event_uid": f"synthetic-{i:06d}",
        "timestamp": iso(dt),
        "source_type": source_type,
        "host": host,
        "event_type": event_type,
        "username": username,
        "source_ip": source_ip,
        "process_name": process_name,
        "process_id": process_id,
        "parent_process_id": parent_process_id,
        "parent_process_name": parent_process_name,
        "command_line": command_line,
        "message": message,
    }


def generate(count, seed):
    if count < 100:
        raise ValueError(
            "Use at least 100 events so normal background activity is represented."
        )

    rng = random.Random(seed)
    start = datetime.now(timezone.utc) - timedelta(days=1)

    events = []

    # Generate normal background Linux and Windows events.
    for i in range(count):
        dt = start + timedelta(seconds=rng.randint(0, 86400))

        if i % 2 == 0:
            user = rng.choice(USERS)
            ip = rng.choice(IPS)

            failed = rng.random() < 0.08

            kind = "ssh_failed" if failed else "ssh_success"

            msg = (
                f"Failed password for {user} from {ip} port 22 ssh2"
                if failed
                else f"Accepted publickey for {user} from {ip} port 22 ssh2"
            )

            events.append(
                make_event(
                    i,
                    dt,
                    "linux",
                    rng.choice(HOSTS[:2]),
                    kind,
                    user,
                    ip,
                    message=msg
                )
            )

        else:
            choices = [
                ("windows_logon_success", "4624", "User logon succeeded"),
                ("windows_logon_failure", "4625", "An account failed to log on"),
                ("windows_process_start", "4688", "A new process has been created"),
            ]

            kind, event_code, msg = rng.choice(choices)

            user = rng.choice(USERS)

            process = "explorer.exe" if event_code == "4688" else None

            events.append(
                make_event(
                    i,
                    dt,
                    "windows",
                    rng.choice(HOSTS[2:]),
                    kind,
                    user,
                    rng.choice(IPS),
                    process,
                    f"EventID={event_code}: {msg}"
                )
            )

    # Planted incidents.
    base = start + timedelta(hours=12)
    planted = []

    # --------------------------------------------------
    # Incident 1: SSH brute force followed by successful login.
    # --------------------------------------------------

    for j in range(6):
        planted.append(
            make_event(
                count + len(planted),
                base + timedelta(minutes=j),
                "linux",
                "office-linux-01",
                "ssh_failed",
                "analyst",
                "203.0.113.250",
                message=(
                    "Failed password for analyst from "
                    "203.0.113.250 port 22 ssh2"
                )
            )
        )

    planted.append(
        make_event(
            count + len(planted),
            base + timedelta(minutes=7),
            "linux",
            "office-linux-01",
            "ssh_success",
            "analyst",
            "203.0.113.250",
            message=(
                "Accepted password for analyst from "
                "203.0.113.250 port 22 ssh2"
            )
        )
    )

    # --------------------------------------------------
    # Incident 2: Windows account added to administrators.
    # --------------------------------------------------

    planted.append(
        make_event(
            count + len(planted),
            base + timedelta(hours=1),
            "windows",
            "office-win-01",
            "windows_user_added_to_admins",
            "temp-admin",
            "192.0.2.99",
            message=(
                "EventID=4728: A member was added to "
                "a security-enabled global group"
            )
        )
    )

    # --------------------------------------------------
    # Incident 3: Suspicious PowerShell execution.
    # --------------------------------------------------

    # Parent process: cmd.exe
    planted.append(
        make_event(
            count + len(planted),
            base + timedelta(hours=2) - timedelta(seconds=1),
            "windows",
            "office-win-02",
            "windows_process_start",
            "sam",
            "192.0.2.22",
            "cmd.exe",
            "EventID=4688: cmd.exe started",
            process_id=3100,
            parent_process_id=1500,
            parent_process_name="explorer.exe",
            command_line="cmd.exe"
        )
    )

    # Child process: suspicious PowerShell.
    planted.append(
        make_event(
            count + len(planted),
            base + timedelta(hours=2),
            "windows",
            "office-win-02",
            "windows_process_start",
            "sam",
            "192.0.2.22",
            "powershell.exe",
            (
                "EventID=4688: powershell.exe "
                "-EncodedCommand <synthetic-test-payload>"
            ),
            process_id=4820,
            parent_process_id=3100,
            parent_process_name="cmd.exe",
            command_line=(
                "powershell.exe -EncodedCommand "
                "<synthetic-test-payload>"
            )
        )
    )

    # Preserve the requested total event count exactly.
    events = events[:count - len(planted)] + planted

    events.sort(key=lambda x: x["timestamp"])

    return events


def main():
    parser = argparse.ArgumentParser(
        description="Generate synthetic Linux and Windows SOC events."
    )

    parser.add_argument(
        "--output",
        default="data/sample_events.jsonl"
    )

    parser.add_argument(
        "--count",
        type=int,
        default=20000
    )

    parser.add_argument(
        "--seed",
        type=int,
        default=42
    )

    args = parser.parse_args()

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)

    events = generate(args.count, args.seed)

    with output.open("w", encoding="utf-8") as f:
        for event in events:
            f.write(json.dumps(event, ensure_ascii=False) + "\n")

    print(f"Wrote {len(events):,} events to {output.resolve()}")

    print(
        "Planted incidents: SSH brute force then success, "
        "new Windows admin, suspicious PowerShell."
    )


if __name__ == "__main__":
    main()