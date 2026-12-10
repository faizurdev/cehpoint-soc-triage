from app.llm import generate_response

prompt = """
You are a cybersecurity analyst.

Analyze this security alert:

Alert: SSH brute force followed by successful login
Severity: HIGH
Source IP: 203.0.113.250
Username: analyst
Failed attempts: 6
Successful logins: 1

Explain:
1. What happened?
2. Why is this suspicious?
3. What should the security analyst investigate next?
"""

print("Sending alert to local Qwen model...\n")

result = generate_response(prompt)

print("AI INVESTIGATION RESULT")
print("=" * 50)
print(result)