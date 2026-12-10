import json

from app.agent import investigate_alert


windows_alert = {
    "title": "Suspicious PowerShell execution",
    "severity": "high",
    "host": "office-win-02",
    "rule_id": "WINDOWS-PS-001",
    "process_id": 4820
}


print("=" * 55)
print("CEHPOINT - WINDOWS AGENT INVESTIGATION")
print("=" * 55)

result = investigate_alert(windows_alert)

print("\nINVESTIGATION STATUS")
print("-" * 55)

print("Status:", result["status"])
print("Tool calls:", result["tool_calls"])
print("Duration:", result["duration_ms"], "ms")

print("\nEVIDENCE SUMMARY")
print("-" * 55)

print(json.dumps(
    result["evidence_summary"],
    indent=4,
    default=str
))

print("\nFINAL INVESTIGATION REPORT")
print("-" * 55)

print(result["report"])

with open(
    "windows_agent_result.json",
    "w",
    encoding="utf-8"
) as file:

    json.dump(
        result,
        file,
        indent=4,
        default=str
    )

print("\nFull investigation saved to windows_agent_result.json")