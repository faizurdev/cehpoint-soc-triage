from app.tools import lookup_process_tree
import json

result = lookup_process_tree(
    host="office-win-02",
    process_id=4820
)

print(json.dumps(result, indent=4))