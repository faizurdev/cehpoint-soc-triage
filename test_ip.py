from app.tools import check_ip_reputation

test_ips = [
    "203.0.113.250",
    "192.168.1.10",
    "8.8.8.8",
    "127.0.0.1",
    "198.51.100.25"
]

for ip in test_ips:
    print("\nChecking IP:", ip)
    result = check_ip_reputation(ip)

    for key, value in result.items():
        print(f"{key}: {value}")

    print("-" * 40)