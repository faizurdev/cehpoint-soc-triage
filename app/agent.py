import json
import re
import time
from datetime import datetime, timezone

from app.llm import generate_response

from app.tools import (
    get_alert_evidence,
    search_logs,
    check_ip_reputation,
    lookup_process_tree,
    search_past_cases
)


# ==========================================
# CONFIGURATION
# ==========================================

MAX_TOOL_CALLS = 5
MAX_INVESTIGATION_SECONDS = 300

AVAILABLE_TOOLS = {
    "get_alert_evidence": get_alert_evidence,
    "search_logs": search_logs,
    "check_ip_reputation": check_ip_reputation,
    "lookup_process_tree": lookup_process_tree,
    "search_past_cases": search_past_cases
}


# ==========================================
# EVENT NORMALIZATION
# ==========================================

def normalize_event(event):

    if not isinstance(event, dict):
        return {}

    normalized = dict(event)

    raw_json = event.get("raw_json")

    if isinstance(raw_json, str):

        try:
            raw_data = json.loads(raw_json)

            if isinstance(raw_data, dict):

                for key, value in raw_data.items():

                    if normalized.get(key) is None:
                        normalized[key] = value

        except (json.JSONDecodeError, TypeError):
            pass

    return normalized


# ==========================================
# EVIDENCE AGGREGATION
# ==========================================

def build_evidence_summary(tool_history):

    unique_events = {}

    summary = {
        "log_events_found": 0,
        "failed_ssh_attempts": 0,
        "successful_ssh_attempts": 0,
        "windows_logon_failures": 0,
        "windows_logon_successes": 0,
        "windows_process_starts": 0,
        "ip_reputation_results": [],
        "process_tree_results": [],
        "past_cases": [],
        "past_cases_found": 0,
        "tool_errors": [],
        "evidence": []
    }

    # --------------------------------------
    # COLLECT TOOL RESULTS
    # --------------------------------------

    for item in tool_history:

        if item["type"] == "tool_error":

            summary["tool_errors"].append({
                "tool": item["tool"],
                "error": item["error"]
            })

            continue

        if item["type"] != "tool_execution":
            continue

        tool = item["tool"]
        result = item["result"]

        # ----------------------------------
        # ALERT-LINKED EVIDENCE AND SEARCHED LOGS
        # ----------------------------------

        if (
            tool in ("get_alert_evidence", "search_logs")
            and isinstance(result, list)
        ):

            for event in result:

                normalized = normalize_event(event)

                event_id = (
                    normalized.get("id")
                    or normalized.get("event_uid")
                )

                if event_id is None:

                    event_id = json.dumps(
                        normalized,
                        sort_keys=True,
                        default=str
                    )

                unique_events[str(event_id)] = normalized

        # ----------------------------------
        # IP REPUTATION
        # ----------------------------------

        elif tool == "check_ip_reputation":

            if isinstance(result, dict):
                summary["ip_reputation_results"].append(result)

        # ----------------------------------
        # PROCESS TREE RESULTS
        # ----------------------------------

        elif tool == "lookup_process_tree":

            if not isinstance(result, dict):
                continue

            summary["process_tree_results"].append(result)

            if result.get("success") is not True:
                continue

            process_records = []

            process = result.get("process")
            parent = result.get("parent_process")

            if isinstance(process, dict):
                process_records.append(process)

            if isinstance(parent, dict):
                process_records.append(parent)

            children = result.get("child_processes", [])

            if isinstance(children, list):
                process_records.extend(children)

            ancestors = result.get("ancestors", [])

            if isinstance(ancestors, list):
                process_records.extend(ancestors)

            for record in process_records:

                if not isinstance(record, dict):
                    continue

                # Only include records backed by actual events.

                if record.get("event_found") is not True:
                    continue

                event_id = record.get("event_id")

                if event_id is None:
                    continue

                normalized = dict(record)

                normalized["id"] = event_id

                normalized["event_type"] = (
                    "windows_process_start"
                )

                unique_events[str(event_id)] = normalized

        # ----------------------------------
        # PAST CASES
        # ----------------------------------

        elif tool == "search_past_cases":

            if isinstance(result, list):
                summary["past_cases"].extend(result)

    # --------------------------------------
    # BUILD CONSOLIDATED EVIDENCE
    # --------------------------------------

    events = list(unique_events.values())

    summary["log_events_found"] = len(events)

    for event in events:

        event_type = event.get("event_type")

        if event_type == "ssh_failed":
            summary["failed_ssh_attempts"] += 1

        elif event_type == "ssh_success":
            summary["successful_ssh_attempts"] += 1

        elif event_type == "windows_logon_failure":
            summary["windows_logon_failures"] += 1

        elif event_type == "windows_logon_success":
            summary["windows_logon_successes"] += 1

        elif event_type == "windows_process_start":
            summary["windows_process_starts"] += 1

        summary["evidence"].append({

            "event_id": event.get("id"),

            "event_uid": event.get("event_uid"),

            "timestamp": event.get("timestamp"),

            "host": event.get("host"),

            "source_type": event.get("source_type"),

            "event_type": event_type,

            "username": event.get("username"),

            "source_ip": event.get("source_ip"),

            "process_name": event.get("process_name"),

            "process_id": event.get("process_id"),

            "parent_process_id": event.get(
                "parent_process_id"
            ),

            "parent_process_name": event.get(
                "parent_process_name"
            ),

            "command_line": event.get("command_line"),

            "line_number": event.get("line_number")

        })

    summary["past_cases_found"] = len(
        summary["past_cases"]
    )

    return summary


# ==========================================
# TOOL EXECUTION
# ==========================================

def execute_and_record(
    tool_name,
    arguments,
    tool_history,
    start_time
):

    if tool_name not in AVAILABLE_TOOLS:
        raise ValueError("Tool is not permitted.")

    if (
        time.perf_counter() - start_time
        >= MAX_INVESTIGATION_SECONDS
    ):

        raise TimeoutError(
            "Investigation time limit reached."
        )

    tool_start = time.perf_counter()

    try:

        result = AVAILABLE_TOOLS[tool_name](**arguments)

        duration = (
            time.perf_counter() - tool_start
        ) * 1000

        tool_history.append({

            "type": "tool_execution",

            "tool": tool_name,

            "arguments": arguments,

            "result": result,

            "duration_ms": round(duration, 2)

        })

        return result

    except Exception as error:

        duration = (
            time.perf_counter() - tool_start
        ) * 1000

        tool_history.append({

            "type": "tool_error",

            "tool": tool_name,

            "arguments": arguments,

            "error": str(error),

            "duration_ms": round(duration, 2)

        })

        return None


# ==========================================
# PROCESS ID DISCOVERY
# ==========================================

def discover_processes(alert, log_result):

    """
    Discover process IDs from alert metadata and
    retrieved security events.

    Returns unique host/PID combinations.
    """

    unique_processes = {}

    # --------------------------------------
    # NORMALIZE ALERT
    # --------------------------------------

    normalized_alert = normalize_event(alert)

    host = (
        normalized_alert.get("host")
        or normalized_alert.get("hostname")
    )

    # --------------------------------------
    # PROCESS ID FROM ALERT
    # --------------------------------------

    alert_process_id = normalized_alert.get("process_id")

    if alert_process_id is not None and host:

        try:

            alert_process_id = int(alert_process_id)

            if alert_process_id > 0:

                unique_processes[
                    (host, alert_process_id)
                ] = {
                    "host": host,
                    "process_id": alert_process_id
                }

        except (ValueError, TypeError):
            pass

    # --------------------------------------
    # PROCESS IDs FROM SEARCH RESULTS
    # --------------------------------------

    if isinstance(log_result, list):

        for event in log_result:

            normalized = normalize_event(event)

            process_id = normalized.get("process_id")

            event_host = (
                normalized.get("host")
                or host
            )

            if process_id is None or not event_host:
                continue

            try:

                process_id = int(process_id)

            except (ValueError, TypeError):
                continue

            if process_id <= 0:
                continue

            unique_processes[
                (event_host, process_id)
            ] = {
                "host": event_host,
                "process_id": process_id
            }

    return list(unique_processes.values())


# ==========================================
# STRUCTURED INVESTIGATION
# ==========================================

def _most_common_indicator(events, field):
    """Return a uniquely dominant indicator from linked alert evidence."""

    values = []

    for event in events:
        normalized = normalize_event(event)
        value = normalized.get(field)

        if isinstance(value, str):
            value = value.strip()
            if value:
                values.append(value)

    if not values:
        return None

    counts = {}
    for value in values:
        counts[value] = counts.get(value, 0) + 1

    ranked = sorted(
        counts.items(),
        key=lambda item: (-item[1], item[0])
    )

    # Do not choose arbitrarily when the top indicators are tied.
    if len(ranked) > 1 and ranked[0][1] == ranked[1][1]:
        return None

    return ranked[0][0]


def _enrich_alert_from_events(alert, linked_events):
    """
    Add indicators derived from alert-linked database evidence.

    Existing alert values are preserved. Missing values are filled only
    when the linked evidence provides an unambiguous value.
    """

    enriched = dict(alert)

    if not linked_events:
        enriched["_evidence_event_count"] = 0
        enriched["_evidence_event_ids"] = []
        return enriched

    for field in ("source_ip", "username", "host"):
        if enriched.get(field) in (None, ""):
            value = _most_common_indicator(linked_events, field)
            if value is not None:
                enriched[field] = value

    timestamps = sorted(
        event.get("timestamp")
        for event in linked_events
        if isinstance(event.get("timestamp"), str)
        and event.get("timestamp")
    )

    enriched["_evidence_event_count"] = len(linked_events)
    enriched["_evidence_event_ids"] = [
        event.get("id")
        for event in linked_events
        if event.get("id") is not None
    ]

    if timestamps:
        enriched["_evidence_first_seen"] = timestamps[0]
        enriched["_evidence_last_seen"] = timestamps[-1]

    return enriched


def run_investigation_tools(
    alert,
    tool_history,
    start_time,
    max_tool_calls
):
    """
    Run a bounded, deterministic investigation.

    The first tool call retrieves the exact events linked to the alert.
    Remaining calls are prioritized as:
      1. Related log search
      2. IP reputation
      3. Relevant process-tree lookup (Windows only)
      4. Past cases

    The total number of calls, including alert-evidence retrieval, never
    exceeds max_tool_calls.
    """

    tool_calls = 0
    normalized_alert = normalize_event(alert)

    # --------------------------------------
    # 1. RETRIEVE AUTHORITATIVE ALERT EVIDENCE
    # --------------------------------------

    alert_id = normalized_alert.get("id")

    if (
        tool_calls < max_tool_calls
        and time.perf_counter() - start_time < MAX_INVESTIGATION_SECONDS
    ):
        linked_events = execute_and_record(
            "get_alert_evidence",
            {"alert_id": alert_id},
            tool_history,
            start_time
        )
        tool_calls += 1
    else:
        linked_events = []

    if not isinstance(linked_events, list):
        linked_events = []

    enriched_alert = _enrich_alert_from_events(
        normalized_alert,
        linked_events
    )

    tool_history.append({
        "type": "alert_enrichment",
        "alert": enriched_alert,
        "linked_event_count": len(linked_events)
    })

    # --------------------------------------
    # 2. SEARCH RELATED LOGS
    # --------------------------------------

    host = enriched_alert.get("host") or enriched_alert.get("hostname")

    log_arguments = {
        "source_ip": enriched_alert.get("source_ip"),
        "username": enriched_alert.get("username"),
        "host": host,
        "limit": 50
    }

    log_arguments = {
        key: value
        for key, value in log_arguments.items()
        if value is not None and value != ""
    }

    log_result = []

    if (
        log_arguments
        and tool_calls < max_tool_calls
        and time.perf_counter() - start_time < MAX_INVESTIGATION_SECONDS
    ):
        result = execute_and_record(
            "search_logs",
            log_arguments,
            tool_history,
            start_time
        )
        tool_calls += 1

        if isinstance(result, list):
            log_result = result

    # --------------------------------------
    # 3. CHECK IP REPUTATION
    # --------------------------------------

    source_ip = enriched_alert.get("source_ip")

    if (
        source_ip
        and tool_calls < max_tool_calls
        and time.perf_counter() - start_time < MAX_INVESTIGATION_SECONDS
    ):
        execute_and_record(
            "check_ip_reputation",
            {"ip_address": source_ip},
            tool_history,
            start_time
        )
        tool_calls += 1

    # --------------------------------------
    # 4. PROCESS TREE LOOKUP (WINDOWS ONLY)
    # --------------------------------------

    event_types = {
        normalize_event(event).get("event_type")
        for event in linked_events + log_result
        if isinstance(event, dict)
    }

    has_windows_process_evidence = (
        "windows_process_start" in event_types
    )

    unique_processes = (
        discover_processes(enriched_alert, linked_events + log_result)
        if has_windows_process_evidence
        else []
    )

    # One process-tree lookup is allowed in this bounded workflow.
    # This preserves room for past-case lookup within the five-call cap.
    if (
        unique_processes
        and tool_calls < max_tool_calls
        and time.perf_counter() - start_time < MAX_INVESTIGATION_SECONDS
    ):
        execute_and_record(
            "lookup_process_tree",
            unique_processes[0],
            tool_history,
            start_time
        )
        tool_calls += 1

    # --------------------------------------
    # 5. SEARCH PREVIOUS CASES
    # --------------------------------------

    if (
        tool_calls < max_tool_calls
        and time.perf_counter() - start_time < MAX_INVESTIGATION_SECONDS
    ):
        case_arguments = {
            "rule_id": enriched_alert.get("rule_id"),
            "severity": enriched_alert.get("severity"),
            "limit": 10
        }

        case_arguments = {
            key: value
            for key, value in case_arguments.items()
            if value is not None and value != ""
        }

        execute_and_record(
            "search_past_cases",
            case_arguments,
            tool_history,
            start_time
        )
        tool_calls += 1

    return tool_calls


# ==========================================
# IP REPUTATION INTERPRETATION
# ==========================================

def format_ip_reputation(results):

    if not results:
        return "IP reputation information is unavailable."

    lines = []

    for result in results:

        if not isinstance(result, dict):

            lines.append("Invalid IP reputation result.")

            continue

        ip = result.get(
            "ip_address",
            "Unknown"
        )

        classification = result.get(
            "classification",
            "unknown"
        )

        suspicious = result.get(
            "listed_as_suspicious"
        )

        lines.append(f"IP address: {ip}")

        lines.append(
            f"Classification: {classification}"
        )

        lines.append(
            f"Listed as suspicious: {suspicious}"
        )

        if classification == "documentation":

            lines.append(
                "Interpretation: Documentation-only IP range. "
                "Not evidence of a real external attacker."
            )

        elif suspicious is True:

            lines.append(
                "Interpretation: Matched the local demonstration "
                "suspicious-IP list. This is not independently "
                "verified threat intelligence."
            )

        elif suspicious is False:

            lines.append(
                "Interpretation: No match in the local demonstration "
                "intelligence list. This does not prove the IP is safe."
            )

    return "\n".join(lines)


# ==========================================
# DETERMINISTIC FINDINGS
# ==========================================

def build_confirmed_findings(alert, evidence):

    findings = []

    findings.append(
        f"Alert: {alert.get('title', 'Unknown')}"
    )

    findings.append(
        f"Severity: {alert.get('severity', 'Unknown')}"
    )

    findings.append(
        f"Host: {alert.get('host', 'Unknown')}"
    )

    findings.append(
        f"Log events collected: {evidence['log_events_found']}"
    )

    findings.append(
        f"Failed SSH attempts: {evidence['failed_ssh_attempts']}"
    )

    findings.append(
        f"Successful SSH attempts: {evidence['successful_ssh_attempts']}"
    )

    findings.append(
        f"Windows logon failures: {evidence['windows_logon_failures']}"
    )

    findings.append(
        f"Windows logon successes: {evidence['windows_logon_successes']}"
    )

    findings.append(
        f"Windows process-start events: {evidence['windows_process_starts']}"
    )

    findings.append(
        f"Previous cases found: {evidence['past_cases_found']}"
    )

    findings.append(
        f"Process tree results: {len(evidence['process_tree_results'])}"
    )

    if evidence["successful_ssh_attempts"] > 0:

        findings.append(
            "A successful SSH authentication event was observed."
        )

    if evidence["failed_ssh_attempts"] > 0:

        findings.append(
            "Failed SSH authentication events were observed."
        )

    if evidence["windows_process_starts"] > 0:

        findings.append(
            "Windows process-start evidence was collected."
        )

    if evidence["tool_errors"]:

        findings.append(
            f"Investigation tool errors: {len(evidence['tool_errors'])}"
        )

    return "\n".join(
        f"- {finding}"
        for finding in findings
    )


# ==========================================
# QWEN ANALYSIS
# ==========================================

def generate_llm_analysis(alert, evidence):

    evidence_source_types = sorted({
        str(item.get("source_type", "")).strip().lower()
        for item in evidence.get("evidence", [])
        if isinstance(item, dict) and item.get("source_type")
    })
    evidence_event_types = sorted({
        str(item.get("event_type", "")).strip().lower()
        for item in evidence.get("evidence", [])
        if isinstance(item, dict) and item.get("event_type")
    })

    if any("windows" in value for value in evidence_source_types) or any(
        value.startswith("windows_") for value in evidence_event_types
    ):
        evidence_scope = "Windows evidence is present in the collected records."
    elif any("linux" in value for value in evidence_source_types) or any(
        value.startswith("ssh_") for value in evidence_event_types
    ):
        evidence_scope = (
            "The collected records are Linux/SSH evidence only. "
            "Do not recommend Windows investigation or discuss Windows "
            "systems, processes, or activity."
        )
    else:
        evidence_scope = (
            "The collected evidence does not establish an operating-system "
            "scope. Do not assume Linux or Windows."
        )

    verified_counts = {
        "log_events_found": evidence.get("log_events_found", 0),
        "failed_ssh_attempts": evidence.get("failed_ssh_attempts", 0),
        "successful_ssh_attempts": evidence.get("successful_ssh_attempts", 0),
        "windows_logon_failures": evidence.get("windows_logon_failures", 0),
        "windows_logon_successes": evidence.get("windows_logon_successes", 0),
        "windows_process_starts": evidence.get("windows_process_starts", 0),
    }

    prompt = f"""
You are assisting a professional SOC analyst. Your response is advisory,
must be grounded only in the supplied records, and must not invent facts.

VERIFIED ALERT:
{json.dumps(alert, indent=2, default=str)}

VERIFIED EVIDENCE:
{json.dumps(evidence, indent=2, default=str)}

VERIFIED COUNTS (use these exact values; do not recalculate or change them):
{json.dumps(verified_counts, indent=2)}

EVIDENCE SCOPE:
{evidence_scope}

IP REPUTATION:
{format_ip_reputation(evidence['ip_reputation_results'])}

STRICT RULES:
1. Treat the supplied Python evidence and verified counts as authoritative.
2. Never invent, estimate, round, or alter event counts, hosts, users, IPs,
   timestamps, operating systems, processes, or prior cases.
3. A successful SSH login alone does not prove account compromise or
   unauthorized access.
4. A documentation-only IP is a synthetic placeholder, not a real attacker
   address and not proof of an internal or external actor.
5. A missing match in demonstration reputation data does not prove safety.
6. Do not assert an attacker identity, location, motive, persistence,
   lateral movement, network segmentation, or broader compromise.
7. Mention only operating systems represented in the evidence scope above.
8. If the evidence is Linux/SSH only, every recommendation must concern
   the Linux host, SSH authentication evidence, or a specific missing fact
   that an analyst can verify on that host. Do not mention Windows.
9. Do not recommend checking files, tools, processes, or logs that are not
   relevant to the supplied event types.
10. Make recommendations conditional and specific. Avoid generic advice.
11. Distinguish observed facts from hypotheses and unknowns.
12. Do not describe unrelated search results as evidence for this alert.
13. If the evidence does not support a useful recommendation, say so.

Return exactly these two sections:

ADDITIONAL ANALYSIS:
Briefly explain only what the verified evidence establishes and what remains
unknown.

RECOMMENDATIONS:
Give at most three concrete, evidence-specific analyst checks. Do not suggest
actions that are unsupported by the collected evidence.

Keep the response under 140 words.
"""

    # Token usage is populated only from counters reported by Ollama.
    # Missing metadata remains None; this code never estimates token usage.
    usage = {
        "token_count": None,
        "prompt_eval_count": None,
        "eval_count": None
    }

    try:
        response = generate_response(
            prompt,
            return_metadata=True
        )
    except Exception:
        return (
            "Additional LLM analysis is unavailable. "
            "Manual analyst review is required.",
            False,
            usage
        )

    if isinstance(response, dict):

        prompt_tokens = response.get("prompt_eval_count")
        completion_tokens = response.get("eval_count")
        total_tokens = response.get("total_token_count")

        # Accept only valid, non-negative integer counters.
        if (
            isinstance(prompt_tokens, int)
            and not isinstance(prompt_tokens, bool)
            and prompt_tokens >= 0
        ):
            usage["prompt_eval_count"] = prompt_tokens

        if (
            isinstance(completion_tokens, int)
            and not isinstance(completion_tokens, bool)
            and completion_tokens >= 0
        ):
            usage["eval_count"] = completion_tokens

        if (
            isinstance(total_tokens, int)
            and not isinstance(total_tokens, bool)
            and total_tokens >= 0
        ):
            usage["token_count"] = total_tokens
        elif (
            usage["prompt_eval_count"] is not None
            and usage["eval_count"] is not None
        ):
            # Both values are actual Ollama counters, not estimates.
            usage["token_count"] = (
                usage["prompt_eval_count"] + usage["eval_count"]
            )

        response_text = response.get("response")

    else:
        # Backward compatibility if generate_response returns plain text.
        response_text = response

    if (
        not isinstance(response_text, str)
        or not response_text.strip()
        or response_text.strip().startswith("ERROR:")
    ):

        return (
            "Additional LLM analysis is unavailable. "
            "Manual analyst review is required.",
            False,
            usage
        )

    return response_text.strip(), True, usage


# ==========================================
# DETERMINISTIC LLM OUTPUT VALIDATION
# ==========================================

def validate_llm_analysis(alert, evidence, llm_analysis):
    """Flag mechanically detectable contradictions in LLM commentary.

    This is a deterministic guardrail, not a semantic-proof system. Timestamp
    chronology is validated separately so legacy data-quality issues do not
    invalidate otherwise sound commentary.
    """
    warnings = []
    text = llm_analysis if isinstance(llm_analysis, str) else ""
    lowered = text.lower()

    evidence_records = evidence.get("evidence", [])
    if not isinstance(evidence_records, list):
        evidence_records = []

    source_types = {
        str(item.get("source_type", "")).strip().lower()
        for item in evidence_records
        if isinstance(item, dict) and item.get("source_type")
    }
    event_types = {
        str(item.get("event_type", "")).strip().lower()
        for item in evidence_records
        if isinstance(item, dict) and item.get("event_type")
    }

    has_linux_evidence = (
        any("linux" in value for value in source_types)
        or any(value.startswith("ssh_") for value in event_types)
    )
    has_windows_evidence = (
        any("windows" in value for value in source_types)
        or any(value.startswith("windows_") for value in event_types)
    )

    # Linux-only evidence must not trigger Windows investigation claims.
    if has_linux_evidence and not has_windows_evidence:
        sentences = re.split(r"(?<=[.!?])\s+|[\r\n]+", lowered)
        action_pattern = re.compile(
            r"\b(?:check|investigate|examine|review|monitor|analy[sz]e|"
            r"inspect|look\s+for|conduct|audit)\b.{0,120}\bwindows?\b"
            r"|\bwindows?\b.{0,100}\b(?:process(?:es)?|machine|"
            r"host|server|system|logs?)\b"
        )
        negative_pattern = re.compile(
            r"\b(?:no|not|without|neither|zero|none|absence|absent)\b"
            r".{0,60}\bwindows?\b"
            r"|\bwindows?\b.{0,45}\b(?:not|absent|none|no)\b"
        )
        if any(
            re.search(r"\bwindows?\b", sentence)
            and not negative_pattern.search(sentence)
            and (
                action_pattern.search(sentence)
                or re.search(
                    r"\b(?:attacker|actor|intruder)\b.{0,100}"
                    r"\b(?:using|on|operating)\b.{0,40}\bwindows?\b",
                    sentence,
                )
            )
            for sentence in sentences
        ):
            warnings.append(
                "AI commentary recommends or asserts Windows activity, but "
                "the collected alert evidence contains Linux/SSH events only."
            )

    # Validate ordinary numeric claims about failed and successful SSH events.
    expected_failed = evidence.get("failed_ssh_attempts", 0)
    expected_success = evidence.get("successful_ssh_attempts", 0)

    failed_patterns = [
        r"\b(\d+)\s+(?:failed|unsuccessful)\s+(?:ssh\s+)?"
        r"(?:login|logon|authentication|auth|ssh)?\s*"
        r"(?:attempts?|events?)\b",
        r"\b(?:failed|unsuccessful)\s+(?:ssh\s+)?"
        r"(?:login|logon|authentication|auth)\b.{0,35}"
        r"\b(?:occurred|happened|were|was|numbered)\s+(\d+)\b",
    ]
    success_patterns = [
        r"\b(\d+)\s+(?:successful|success)\s+(?:ssh\s+)?"
        r"(?:login|logon|authentication|auth|ssh)?\s*"
        r"(?:attempts?|events?)\b",
        r"\b(?:successful|success)\s+(?:ssh\s+)?"
        r"(?:login|logon|authentication|auth)\b.{0,35}"
        r"\b(?:occurred|happened|were|was|numbered)\s+(\d+)\b",
    ]

    for pattern in failed_patterns:
        match = re.search(pattern, lowered)
        if match:
            claimed = int(match.group(1))
            if claimed != expected_failed:
                warnings.append(
                    f"AI text claims {claimed} failed SSH/login attempts; "
                    f"the verified evidence contains {expected_failed}."
                )
            break

    for pattern in success_patterns:
        match = re.search(pattern, lowered)
        if match:
            claimed = int(match.group(1))
            if claimed != expected_success:
                warnings.append(
                    f"AI text claims {claimed} successful SSH/login attempts; "
                    f"the verified evidence contains {expected_success}."
                )
            break

    # Catch reversed wording such as "a successful login was attempted six
    # times" where the count is attached to the verb rather than the noun.
    reversed_success_patterns = [
        r"\b(?:successful|success)\s+(?:ssh\s+)?"
        r"(?:login|logon|authentication|auth)\b"
        r".{0,45}\b(?:was\s+)?(?:attempted|occurred|happened|made)\s+"
        r"(\d+|one|two|three|four|five|six|seven|eight|nine|ten)\s+times?\b",
        r"\b(\d+)\s+(?:failed|unsuccessful)\b.{0,45}"
        r"\b(?:successful|success)\s+(?:ssh\s+)?"
        r"(?:login|logon|authentication|auth)\b",
    ]
    for pattern in reversed_success_patterns:
        match = re.search(pattern, lowered)
        if match:
            number_text = match.group(1)
            number_words = {
                "one": 1, "two": 2, "three": 3, "four": 4, "five": 5,
                "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10,
            }
            claimed = (
                int(number_text) if number_text.isdigit()
                else number_words[number_text]
            )
            # In the second pattern the number describes failures, not
            # successes; the numeric failed-count check above handles it.
            if "attempted" in pattern and claimed != expected_success:
                warnings.append(
                    f"AI wording associates {claimed} attempts with a "
                    f"successful SSH login; the verified evidence contains "
                    f"{expected_success} successful SSH attempt(s)."
                )
            break

    # Check only hostnames explicitly introduced as a host/server/machine.
    known_hosts = {
        str(item.get("host")).strip().lower()
        for item in evidence_records
        if isinstance(item, dict) and item.get("host")
    }
    alert_host = alert.get("host") or alert.get("hostname")
    if alert_host:
        known_hosts.add(str(alert_host).strip().lower())

    if known_hosts:
        host_patterns = re.findall(
            r"\b(?:host|hostname|server|machine)\s*"
            r"(?:is|:|=|named)?\s*"
            r"['\"`]?([a-z0-9][a-z0-9.-]*-[a-z0-9.-]+)",
            lowered,
        )
        unknown_hosts = sorted({
            token.strip(".,;:!?")
            for token in host_patterns
            if token.strip(".,;:!?") not in known_hosts
        })
        for host in unknown_hosts[:3]:
            warnings.append(
                f"AI text may reference host '{host}', which is not "
                "present in the collected evidence."
            )

    # Validate claims about each IP against the structured reputation result.
    reputation_results = evidence.get("ip_reputation_results", [])
    if not isinstance(reputation_results, list):
        reputation_results = []

    reputation_checks_performed = False
    for result in reputation_results:
        if not isinstance(result, dict):
            continue
        ip_address = result.get("ip_address")
        listed = result.get("listed_as_suspicious")
        if not isinstance(ip_address, str) or not ip_address.strip():
            continue
        if not isinstance(listed, bool):
            continue

        reputation_checks_performed = True
        escaped_ip = re.escape(ip_address.lower())
        ip_mentions = list(re.finditer(escaped_ip, lowered))
        if not ip_mentions:
            continue

        # Inspect only nearby text around the IP; do not infer a claim from
        # the mere presence of the address in a raw evidence quotation.
        for ip_match in ip_mentions:
            window = lowered[
                max(0, ip_match.start() - 110):
                min(len(lowered), ip_match.end() + 150)
            ]
            claim_pattern = re.compile(
                r"(?:listed|flagged|marked|identified|classified|"
                r"reported|known|considered|deemed).{0,45}"
                r"(?:suspicious|malicious|dangerous|bad|threat)"
                r"|(?:suspicious|malicious|dangerous|bad|threat)"
                r".{0,45}(?:listed|flagged|marked|identified|reported)"
            )
            if not claim_pattern.search(window):
                continue

            negative_claim = re.search(
                r"\b(?:not|never|no|isn't|is\s+not|wasn't|was\s+not|"
                r"not\s+listed|no\s+match)\b.{0,55}"
                r"\b(?:listed|flagged|marked|identified|suspicious|"
                r"malicious|dangerous|threat)\b"
                r"|\b(?:not|never|no)\b.{0,35}"
                r"\b(?:suspicious|malicious|dangerous|threat)\b",
                window,
            )
            affirmative_claim = bool(claim_pattern.search(window)) and not bool(
                negative_claim
            )

            if listed is False and affirmative_claim:
                warnings.append(
                    f"AI text describes {ip_address} as suspicious or "
                    "malicious, but the verified reputation result says "
                    "listed_as_suspicious is False."
                )
                break
            if listed is True and negative_claim:
                warnings.append(
                    f"AI text says {ip_address} is not suspicious or not "
                    "listed, but the verified reputation result says "
                    "listed_as_suspicious is True."
                )
                break

    checks = [
        "operating_system_consistency",
        "failed_ssh_count_consistency",
        "successful_ssh_count_consistency",
        "reversed_ssh_success_count_consistency",
        "host_reference_review",
    ]
    if reputation_checks_performed:
        checks.append("ip_reputation_consistency")

    return {
        "passed": not warnings,
        "warnings": warnings,
        "checks_performed": checks,
    }


# ==========================================
# EVIDENCE DATA-QUALITY VALIDATION
# ==========================================

def _parse_iso_timestamp(value):
    """Parse an ISO-8601 timestamp; assume UTC only if no zone is supplied."""

    if not isinstance(value, str) or not value.strip():
        return None

    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError, OverflowError):
        return None


def validate_evidence_timestamps(alert, evidence):
    """Report alert/evidence chronology problems without failing LLM validation."""

    warnings = []
    alert_created_value = alert.get("created_at")
    evidence_records = evidence.get("evidence", [])

    if not alert_created_value:
        return {
            "passed": True,
            "warnings": [],
            "checks_performed": ["alert_event_timestamp_order"],
        }

    alert_created = _parse_iso_timestamp(alert_created_value)
    if alert_created is None:
        warnings.append("Alert created_at is missing or is not a valid ISO-8601 timestamp.")
        return {
            "passed": False,
            "warnings": warnings,
            "checks_performed": ["alert_event_timestamp_order"],
        }

    event_times = []
    invalid_event_timestamps = 0

    for item in evidence_records if isinstance(evidence_records, list) else []:
        if not isinstance(item, dict) or not item.get("timestamp"):
            continue

        parsed = _parse_iso_timestamp(item.get("timestamp"))
        if parsed is None:
            invalid_event_timestamps += 1
        else:
            event_times.append(parsed)

    if invalid_event_timestamps:
        warnings.append(
            f"{invalid_event_timestamps} linked event timestamp(s) could not "
            "be parsed as ISO-8601."
        )

    if event_times and alert_created < min(event_times):
        warnings.append(
            "Alert created_at predates every linked evidence event. "
            "This may be a legacy synthetic-data inconsistency; preserve "
            "the original records and verify their provenance."
        )

    return {
        "passed": not warnings,
        "warnings": warnings,
        "checks_performed": ["alert_event_timestamp_order"],
    }


# ==========================================
# FINAL REPORT ASSEMBLY
# ==========================================

def build_final_report(
    alert, evidence, llm_analysis, llm_validation=None, evidence_quality=None
):

    confirmed_findings = build_confirmed_findings(
        alert,
        evidence
    )

    ip_analysis = format_ip_reputation(
        evidence["ip_reputation_results"]
    )

    process_analysis = json.dumps(
        evidence["process_tree_results"],
        indent=2,
        default=str
    )

    past_cases_analysis = json.dumps(
        evidence["past_cases"],
        indent=2,
        default=str
    )

    evidence_records = json.dumps(
        evidence["evidence"],
        indent=2,
        default=str
    )

    tool_errors = json.dumps(
        evidence["tool_errors"],
        indent=2,
        default=str
    )

    validation_text = json.dumps(
        llm_validation or {"passed": True, "warnings": []},
        indent=2,
        default=str
    )

    evidence_quality_text = json.dumps(
        evidence_quality or {"passed": True, "warnings": []},
        indent=2,
        default=str
    )

    if llm_validation is not None and not llm_validation.get("passed", False):
        report_llm_analysis = (
            "AI commentary withheld because deterministic validation found "
            "one or more contradictions with verified evidence. "
            "Review the AI Output Validation section. The confirmed Python "
            "findings and collected evidence remain available above."
        )
    else:
        report_llm_analysis = llm_analysis

    report = f"""
CEHPOINT - SOC INVESTIGATION REPORT
==================================

1. EXECUTIVE SUMMARY
--------------------

Alert: {alert.get('title', 'Unknown')}
Severity: {alert.get('severity', 'Unknown')}
Host: {alert.get('host', 'Unknown')}

This report was assembled using verified Python evidence.
Additional interpretation is generated separately by the LLM.

2. CONFIRMED FINDINGS
---------------------

{confirmed_findings}

3. IP REPUTATION ANALYSIS
-------------------------

{ip_analysis}

4. PROCESS INVESTIGATION
------------------------

{process_analysis}

5. PREVIOUS CASE ANALYSIS
-------------------------

Cases found: {evidence['past_cases_found']}

{past_cases_analysis}

6. COLLECTED EVIDENCE
---------------------

{evidence_records}

7. ADDITIONAL ANALYSIS AND RECOMMENDATIONS (UNVERIFIED AI COMMENTARY)
---------------------------------------------------------------------

{report_llm_analysis}

8. AI OUTPUT VALIDATION
-----------------------

{validation_text}

9. EVIDENCE DATA QUALITY
------------------------

{evidence_quality_text}

10. TOOL ERRORS
---------------

{tool_errors}

11. ANALYST VERDICT
-------------------

The collected evidence confirms the events listed in the
confirmed findings section.

A successful authentication event does not independently
prove unauthorized access or account compromise.

The analyst must review the available evidence and determine
the final incident disposition.

==================================
END OF INVESTIGATION REPORT
==================================
"""

    return report.strip()


# ==========================================
# MAIN INVESTIGATION FUNCTION
# ==========================================

def investigate_alert(
    alert,
    max_tool_calls=MAX_TOOL_CALLS
):

    if not isinstance(alert, dict) or not alert:

        raise ValueError(
            "Alert must be a non-empty dictionary."
        )

    if (
        not isinstance(max_tool_calls, int)
        or isinstance(max_tool_calls, bool)
        or not 1 <= max_tool_calls <= MAX_TOOL_CALLS
    ):

        raise ValueError(
            f"Maximum tool calls must be between 1 and {MAX_TOOL_CALLS}."
        )

    start_time = time.perf_counter()

    tool_history = []

    # --------------------------------------
    # RUN INVESTIGATION
    # --------------------------------------

    tool_calls = run_investigation_tools(
        alert,
        tool_history,
        start_time,
        max_tool_calls
    )

    enriched_alert = next(
        (
            item["alert"]
            for item in reversed(tool_history)
            if item.get("type") == "alert_enrichment"
            and isinstance(item.get("alert"), dict)
        ),
        dict(alert)
    )

    # --------------------------------------
    # AGGREGATE EVIDENCE
    # --------------------------------------

    evidence_summary = build_evidence_summary(
        tool_history
    )

    # --------------------------------------
    # GENERATE ADDITIONAL LLM ANALYSIS
    # --------------------------------------

    llm_analysis = (
        "Additional LLM analysis was not generated."
    )

    llm_success = False

    llm_usage = {
        "token_count": None,
        "prompt_eval_count": None,
        "eval_count": None
    }

    if (
        time.perf_counter() - start_time
        < MAX_INVESTIGATION_SECONDS
    ):

        try:

            (
                llm_analysis,
                llm_success,
                llm_usage
            ) = generate_llm_analysis(
                enriched_alert,
                evidence_summary
            )

        except Exception:

            llm_analysis = (
                "LLM analysis failed. "
                "Manual analyst review is required."
            )

            llm_success = False

    # --------------------------------------
    # VALIDATE LLM COMMENTARY AGAINST EVIDENCE
    # --------------------------------------

    llm_validation = validate_llm_analysis(
        enriched_alert,
        evidence_summary,
        llm_analysis
    )

    evidence_quality = validate_evidence_timestamps(
        enriched_alert,
        evidence_summary
    )

    # --------------------------------------
    # ASSEMBLE FINAL REPORT
    # --------------------------------------

    final_report = build_final_report(
        enriched_alert,
        evidence_summary,
        llm_analysis,
        llm_validation,
        evidence_quality
    )

    # --------------------------------------
    # STATUS
    # --------------------------------------

    if evidence_summary["tool_errors"]:

        status = "completed_with_tool_errors"

    elif not llm_success:

        status = "completed_with_llm_fallback"

    elif not llm_validation["passed"]:

        status = "completed_with_llm_warnings"

    else:

        status = "completed"

    # --------------------------------------
    # RETURN RESULT
    # --------------------------------------

    duration_ms = (
        time.perf_counter() - start_time
    ) * 1000

    return {

        "status": status,

        "alert": enriched_alert,

        "report": final_report,

        "tool_history": tool_history,

        "evidence_summary": evidence_summary,

        "llm_analysis": llm_analysis,

        "llm_validation": llm_validation,

        "evidence_quality": evidence_quality,

        "tool_calls": tool_calls,

        "max_tool_calls": max_tool_calls,

        "token_count": llm_usage.get("token_count"),

        "prompt_eval_count": llm_usage.get("prompt_eval_count"),

        "eval_count": llm_usage.get("eval_count"),

        "duration_ms": round(duration_ms, 2)

    }