import re
from urllib.parse import unquote
from collections import Counter

LOG_FILE = "test-logs.txt"

suspicious_patterns = {
    "SQL Injection": [
        r"union\s+select",
        r"or\s+1=1",
        r"select\s+.*from"
    ],
    "XSS": [
        r"<script",
        r"javascript:",
        r"onerror\s*="
    ]
}

with open(LOG_FILE, "r") as file:
    logs = file.readlines()

ip_addresses = Counter()
threat_counts = Counter()
alerts = []

print("===== BLUE TEAM LOG ANALYZER =====")
print(f"Total log lines: {len(logs)}")

for line in logs:
    decoded_line = unquote(line)

    ip_match = re.match(r"^(\S+)", line)

    if ip_match:
        ip = ip_match.group(1)
        ip_addresses[ip] += 1

    for attack_type, patterns in suspicious_patterns.items():
        for pattern in patterns:
            if re.search(pattern, decoded_line, re.IGNORECASE):
                threat_counts[attack_type] += 1
                alerts.append((attack_type, ip, line.strip()))
                break
        else:
            continue

        break

print("\n===== IP ANALYSIS =====")

for ip, count in ip_addresses.items():
    print(f"{ip}: {count} requests")

print("\n===== THREAT DETECTION =====")

for attack_type, ip, line in alerts:
    print(f"[ALERT] {attack_type} detected from {ip}")
    print(line)

print("\n===== SECURITY SUMMARY =====")
print(f"Total SQL Injection alerts: {threat_counts['SQL Injection']}")
print(f"Total XSS alerts: {threat_counts['XSS']}")
print(f"Total suspicious requests: {len(alerts)}")
# Generate Security Report

with open("security_report.txt", "w") as report:

    report.write("===== BLUE TEAM SECURITY REPORT =====\n\n")

    report.write(f"Total log lines: {len(logs)}\n")

    report.write("\n===== IP ANALYSIS =====\n")

    for ip, count in ip_addresses.items():
        report.write(f"{ip}: {count} requests\n")

    report.write("\n===== THREAT SUMMARY =====\n")

    report.write(
        f"SQL Injection alerts: {threat_counts['SQL Injection']}\n"
    )

    report.write(
        f"XSS alerts: {threat_counts['XSS']}\n"
    )

    report.write(
        f"Total suspicious requests: {len(alerts)}\n"
    )

    report.write("\n===== DETECTED ALERTS =====\n")

    for attack_type, ip, line in alerts:
        report.write(f"\n[ALERT] {attack_type} from {ip}\n")
        report.write(line + "\n")

print("\nSecurity report saved: security_report.txt")
