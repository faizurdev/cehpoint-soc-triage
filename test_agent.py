import json
from app.agent import investigate_alert

# Synthetic SSH brute-force alert
alert = {
    "alert_id": 1,
    "rule_id": "LINUX-SSH-001",
    "title": "SSH brute force followed by successful login",
    "severity": "high",
    "host": "office-linux-01",
    "username": "analyst",
    "source_ip": "203.0.113.250",
    "summary": (
        "Six failed SSH login attempts followed by "
        "a successful login."
    )
}

print("=" * 60)
print("CEHPOINT - AGENTIC SOC INVESTIGATION")
print("=" * 60)

print("\nStarting investigation...\n")

result = investigate_alert(alert)

print("\nINVESTIGATION RESULT")
print("=" * 60)

print("Status:", result["status"])
print("Tool calls:", result["tool_calls"])
print("Maximum tool calls:", result["max_tool_calls"])
print("Duration:", result["duration_ms"], "ms")

print("\nTOOL EXECUTION HISTORY")
print("=" * 60)

for item in result["tool_history"]:
    print(json.dumps(item, indent=4))

print("\nFINAL INVESTIGATION REPORT")
print("=" * 60)

print(result["report"])

# Save the result for inspection.
with open(
    "agent_test_result.json",
    "w",
    encoding="utf-8"
) as file:
    json.dump(result, file, indent=4, ensure_ascii=False)

print("\nFull investigation saved to agent_test_result.json")