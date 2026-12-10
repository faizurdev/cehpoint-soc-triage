from app.tools import search_past_cases
import json

print("Searching previous SOC cases...\n")

results = search_past_cases(limit=10)

if results:
    print(json.dumps(results, indent=4))
else:
    print("No previous cases found.")

print("\nTotal cases returned:", len(results))