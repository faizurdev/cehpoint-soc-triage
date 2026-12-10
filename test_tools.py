from app.tools import search_logs

print("Searching SOC database...")
print("=" * 50)

results = search_logs(source_ip="203.0.113.250")

print(f"Events found: {len(results)}")

for event in results:
    print("\nTimestamp:", event["timestamp"])
    print("Host:", event["host"])
    print("Username:", event["username"])
    print("Source IP:", event["source_ip"])
    print("Event:", event["event_type"])
    print("Message:", event["message"])
    print("Line number:", event["line_number"])
    print("-" * 50)