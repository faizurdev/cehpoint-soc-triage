import ipaddress
import json
import sqlite3

from pathlib import Path
from typing import Optional


# ==========================================
# DATABASE CONFIGURATION
# ==========================================

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "data" / "soc_triage.db"

MAX_PROCESS_EVENTS = 1000
MAX_CHILD_PROCESSES = 100
MAX_ANCESTOR_DEPTH = 10


# ==========================================
# LOCAL DEMONSTRATION IP INTELLIGENCE
# ==========================================

SUSPICIOUS_IPS = {
    "198.51.100.25",
    "192.0.2.50",
    "10.10.10.99"
}

DOCUMENTATION_NETWORKS = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24")
]


# ==========================================
# READ-ONLY DATABASE CONNECTION
# ==========================================

def get_readonly_connection():
    """
    Create a read-only SQLite connection.

    Database writes are blocked by SQLite itself.
    """

    connection = sqlite3.connect(
        f"{DB_PATH.as_uri()}?mode=ro",
        uri=True,
        timeout=5
    )

    connection.row_factory = sqlite3.Row

    return connection


# ==========================================
# TOOL 1: SEARCH SECURITY LOGS
# ==========================================

def search_logs(
    source_ip: Optional[str] = None,
    username: Optional[str] = None,
    host: Optional[str] = None,
    limit: int = 50
) -> list[dict]:
    """
    Search security events stored in SQLite.

    This is a read-only investigation tool.
    """

    if not isinstance(limit, int) or isinstance(limit, bool):
        raise ValueError("Limit must be an integer.")

    if not 1 <= limit <= 100:
        raise ValueError("Limit must be between 1 and 100.")

    query = """
        SELECT
            id,
            timestamp,
            source_type,
            host,
            event_type,
            username,
            source_ip,
            process_name,
            message,
            raw_json,
            line_number
        FROM events
        WHERE 1=1
    """

    parameters = []

    if source_ip:
        query += " AND source_ip = ?"
        parameters.append(source_ip)

    if username:
        query += " AND username = ?"
        parameters.append(username)

    if host:
        query += " AND host = ?"
        parameters.append(host)

    query += " ORDER BY timestamp DESC LIMIT ?"

    parameters.append(limit)

    connection = get_readonly_connection()

    try:
        cursor = connection.execute(
            query,
            parameters
        )

        results = cursor.fetchall()

        return [
            dict(row)
            for row in results
        ]

    finally:
        connection.close()


# ==========================================
# TOOL 1B: RETRIEVE ALERT-LINKED EVIDENCE
# ==========================================

MAX_ALERT_EVIDENCE_EVENTS = 1000


def get_alert_evidence(alert_id: int) -> list[dict]:
    """
    Retrieve the events explicitly linked to an alert.

    This is the authoritative starting point for an investigation.
    It uses the alert_events relationship and a read-only connection.
    """

    if (
        not isinstance(alert_id, int)
        or isinstance(alert_id, bool)
        or alert_id <= 0
    ):
        raise ValueError("Alert ID must be a positive integer.")

    connection = get_readonly_connection()

    try:
        rows = connection.execute(
            """
            SELECT
                e.id,
                e.event_uid,
                e.source_id,
                e.line_number,
                e.timestamp,
                e.source_type,
                e.host,
                e.event_type,
                e.username,
                e.source_ip,
                e.process_name,
                e.message,
                e.raw_json
            FROM alert_events AS ae
            JOIN events AS e
                ON e.id = ae.event_id
            WHERE ae.alert_id = ?
            ORDER BY e.timestamp ASC, e.id ASC
            LIMIT ?
            """,
            (alert_id, MAX_ALERT_EVIDENCE_EVENTS)
        ).fetchall()

        return [dict(row) for row in rows]

    finally:
        connection.close()


# ==========================================
# TOOL 2: CHECK IP REPUTATION
# ==========================================

def check_ip_reputation(ip_address: str) -> dict:
    """
    Classify an IP address and check the local
    demonstration suspicious-IP intelligence list.

    This does not perform a live threat-intelligence lookup.
    """

    if not isinstance(ip_address, str):

        return {
            "ip_address": str(ip_address),
            "valid": False,
            "error": "IP address must be a string."
        }

    try:
        ip = ipaddress.ip_address(
            ip_address.strip()
        )

    except ValueError:

        return {
            "ip_address": ip_address,
            "valid": False,
            "error": "Invalid IP address."
        }

    if any(
        ip in network
        for network in DOCUMENTATION_NETWORKS
    ):

        classification = "documentation"

    elif ip.is_loopback:

        classification = "loopback"

    elif ip.is_private:

        classification = "private"

    elif ip.is_reserved:

        classification = "reserved"

    elif ip.is_global:

        classification = "public"

    else:

        classification = "special-purpose"

    is_suspicious = str(ip) in SUSPICIOUS_IPS

    return {
        "ip_address": str(ip),
        "valid": True,
        "version": ip.version,
        "classification": classification,
        "is_global": ip.is_global,
        "is_private": ip.is_private,
        "is_loopback": ip.is_loopback,
        "is_reserved": ip.is_reserved,
        "listed_as_suspicious": is_suspicious,
        "reputation_source": "local_demo_intelligence"
    }


# ==========================================
# TOOL 3: WINDOWS PROCESS TREE LOOKUP
# ==========================================

def lookup_process_tree(
    host: str,
    process_id: int
) -> dict:
    """
    Investigate a Windows process.

    Retrieves:
    1. Requested process.
    2. Direct parent process.
    3. Direct child processes.
    4. Available ancestor processes.

    Uses SQLite JSON extraction to locate process IDs
    directly instead of searching only recent events.

    All database access is read-only.
    """

    # --------------------------------------
    # VALIDATE HOSTNAME
    # --------------------------------------

    if not isinstance(host, str) or not host.strip():

        return {
            "success": False,
            "error": "A valid hostname is required."
        }

    # --------------------------------------
    # VALIDATE PROCESS ID
    # --------------------------------------

    if (
        not isinstance(process_id, int)
        or isinstance(process_id, bool)
        or process_id <= 0
    ):

        return {
            "success": False,
            "error": "Process ID must be a positive integer."
        }

    host = host.strip()

    connection = get_readonly_connection()

    try:

        # --------------------------------------
        # HELPER: FIND PROCESS BY EXACT PID
        # --------------------------------------

        def find_process(pid, before_timestamp=None):

            query = """
                SELECT
                    id,
                    timestamp,
                    host,
                    username,
                    process_name,
                    raw_json,
                    line_number
                FROM events
                WHERE host = ?
                  AND event_type = 'windows_process_start'
                  AND json_valid(raw_json)
                  AND CAST(
                      json_extract(raw_json, '$.process_id')
                      AS INTEGER
                  ) = ?
            """

            parameters = [host, pid]

            if before_timestamp is not None:
                query += " AND timestamp <= ?"
                parameters.append(before_timestamp)

            query += """
                ORDER BY timestamp DESC
                LIMIT 1
            """

            row = connection.execute(
                query,
                parameters
            ).fetchone()

            if row is None:
                return None

            try:
                event = json.loads(row["raw_json"])

            except (json.JSONDecodeError, TypeError):
                return None

            if not isinstance(event, dict):
                return None

            return {
                "event_id": row["id"],
                "timestamp": row["timestamp"],
                "host": row["host"],
                "username": row["username"],
                "process_name": event.get("process_name"),
                "process_id": event.get("process_id"),
                "parent_process_id": event.get(
                    "parent_process_id"
                ),
                "parent_process_name": event.get(
                    "parent_process_name"
                ),
                "command_line": event.get("command_line"),
                "line_number": row["line_number"],
                "event_found": True
            }

        # --------------------------------------
        # FIND REQUESTED PROCESS
        # --------------------------------------

        process = find_process(process_id)

        if process is None:

            return {
                "success": False,
                "host": host,
                "process_id": process_id,
                "error": (
                    "Process not found in the database "
                    "for the specified host."
                ),
                "lookup_method": "SQLite JSON extraction",
                "read_only": True
            }

        # --------------------------------------
        # FIND DIRECT PARENT PROCESS
        # --------------------------------------

        parent = None

        parent_pid = process.get("parent_process_id")

        if (
            isinstance(parent_pid, int)
            and not isinstance(parent_pid, bool)
            and parent_pid > 0
        ):

            parent = find_process(
                parent_pid,
                process["timestamp"]
            )

        if parent is None and parent_pid is not None:

            parent = {
                "process_name": process.get(
                    "parent_process_name"
                ),
                "process_id": parent_pid,
                "event_found": False
            }

        # --------------------------------------
        # FIND DIRECT CHILD PROCESSES
        # --------------------------------------

        child_rows = connection.execute(
            """
            SELECT
                id,
                timestamp,
                host,
                username,
                process_name,
                raw_json,
                line_number
            FROM events
            WHERE host = ?
              AND event_type = 'windows_process_start'
              AND timestamp >= ?
              AND json_valid(raw_json)
              AND CAST(
                  json_extract(
                      raw_json,
                      '$.parent_process_id'
                  ) AS INTEGER
              ) = ?
            ORDER BY timestamp ASC
            LIMIT ?
            """,
            (
                host,
                process["timestamp"],
                process_id,
                MAX_CHILD_PROCESSES
            )
        ).fetchall()

        children = []

        for row in child_rows:

            try:
                event = json.loads(row["raw_json"])

            except (json.JSONDecodeError, TypeError):
                continue

            if not isinstance(event, dict):
                continue

            children.append({
                "event_id": row["id"],
                "timestamp": row["timestamp"],
                "host": row["host"],
                "username": row["username"],
                "process_name": event.get("process_name"),
                "process_id": event.get("process_id"),
                "parent_process_id": event.get(
                    "parent_process_id"
                ),
                "parent_process_name": event.get(
                    "parent_process_name"
                ),
                "command_line": event.get("command_line"),
                "line_number": row["line_number"],
                "event_found": True
            })

        # --------------------------------------
        # TRACE ANCESTOR PROCESSES
        # --------------------------------------

        ancestors = []

        current = process

        visited = {process_id}

        for _ in range(MAX_ANCESTOR_DEPTH):

            next_pid = current.get("parent_process_id")

            if (
                not isinstance(next_pid, int)
                or isinstance(next_pid, bool)
                or next_pid <= 0
            ):
                break

            if next_pid in visited:
                break

            visited.add(next_pid)

            ancestor = find_process(
                next_pid,
                current["timestamp"]
            )

            if ancestor is None:

                ancestors.append({
                    "process_id": next_pid,
                    "process_name": current.get(
                        "parent_process_name"
                    ),
                    "event_found": False
                })

                break

            ancestors.append(ancestor)

            current = ancestor

        # --------------------------------------
        # RETURN INVESTIGATION RESULT
        # --------------------------------------

        return {
            "success": True,
            "host": host,

            "process": process,

            "parent_process": parent,

            "child_processes": children,

            "ancestors": ancestors,

            "lookup_method": "SQLite JSON extraction",

            "child_process_limit": MAX_CHILD_PROCESSES,

            "ancestor_depth_limit": MAX_ANCESTOR_DEPTH,

            "evidence_source": "SQLite raw_json",

            "read_only": True
        }

    finally:
        connection.close()


# ==========================================
# TOOL 4: SEARCH PAST SOC CASES
# ==========================================

def search_past_cases(
    rule_id: Optional[str] = None,
    severity: Optional[str] = None,
    verdict: Optional[str] = None,
    limit: int = 10
) -> list[dict]:
    """
    Search historical SOC cases using alert rule,
    severity, and analyst verdict.

    This is a read-only investigation tool.
    """

    if not isinstance(limit, int) or isinstance(limit, bool):

        raise ValueError(
            "Limit must be an integer."
        )

    if not 1 <= limit <= 50:

        raise ValueError(
            "Limit must be between 1 and 50."
        )

    query = """
        SELECT
            c.id AS case_id,
            c.alert_id,
            c.status AS case_status,
            c.assigned_to,
            c.verdict,
            c.created_at AS case_created_at,

            a.alert_uid,
            a.rule_id,
            a.title AS alert_title,
            a.severity,
            a.status AS alert_status,
            a.summary AS alert_summary,
            a.created_at AS alert_created_at

        FROM cases c

        JOIN alerts a
            ON c.alert_id = a.id

        WHERE 1=1
    """

    parameters = []

    if rule_id:

        query += " AND a.rule_id = ?"

        parameters.append(rule_id)

    if severity:

        query += " AND a.severity = ?"

        parameters.append(
            severity.upper()
        )

    if verdict:

        query += " AND c.verdict = ?"

        parameters.append(
            verdict.lower()
        )

    query += """
        ORDER BY c.created_at DESC
        LIMIT ?
    """

    parameters.append(limit)

    connection = get_readonly_connection()

    try:

        results = connection.execute(
            query,
            parameters
        ).fetchall()

        return [
            dict(row)
            for row in results
        ]

    finally:

        connection.close()