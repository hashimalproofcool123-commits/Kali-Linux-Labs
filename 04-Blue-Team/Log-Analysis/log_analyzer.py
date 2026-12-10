import re
from urllib.parse import unquote
from collections import Counter
from datetime import datetime

LOG_FILE = "apache-dvwa.log"
REQUEST_THRESHOLD = 10
FAILED_LOGIN_THRESHOLD = 5
TIME_WINDOW_SECONDS = 60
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
status_codes = Counter()
http_errors = Counter()
failed_logins = Counter()
failed_login_times = {}
alerts = []
normal_activity_count = 0
severity_counts = Counter({
    "HIGH": 0,
    "MEDIUM": 0,
    "LOW": 0
})
SEVERITY_LEVELS = {
    "SQL Injection": "HIGH",
    "XSS": "HIGH",
    "Brute Force": "HIGH",
    "Suspicious IP": "MEDIUM",
    "HTTP Error": "MEDIUM",
    "Normal Activity": "LOW"
}

MITRE_MAPPING = {
    "SQL Injection": {
        "id": "T1190",
        "name": "Exploit Public-Facing Application"
    },
    "Brute Force": {
        "id": "T1110",
        "name": "Brute Force"
    }
}

print("===== BLUE TEAM LOG ANALYZER =====")
print(f"Total log lines: {len(logs)}")

for line in logs:
    decoded_line = unquote(line)
    status_match = re.search(r'"[A-Z]+\s+[^"]+"\s+(\d{3})', line)

    if status_match:
        status_code = status_match.group(1)
        status_codes[status_code] += 1
        if status_code.startswith(("4", "5")):
            http_errors[status_code] += 1
            severity_counts[SEVERITY_LEVELS["HTTP Error"]] += 1

    ip_match = re.match(r"^(\S+)", line)

    if ip_match:
        ip = ip_match.group(1)
        ip_addresses[ip] += 1
    if re.search(r'POST\s+/login', line, re.IGNORECASE):
          if re.search(r'\s(401|403)\s', line):
              failed_logins[ip] += 1

              timestamp_match = re.search(r'\[([^\]]+)\]', line)

              if timestamp_match:
                  try:
                      timestamp = datetime.strptime(
                          timestamp_match.group(1),
                          "%d/%b/%Y:%H:%M:%S %z"
                      )

                      failed_login_times.setdefault(ip, []).append(timestamp)

                  except ValueError:
                      pass

    detected_threat = False

    for attack_type, patterns in suspicious_patterns.items():
        for pattern in patterns:
            if re.search(pattern, decoded_line, re.IGNORECASE):
                threat_counts[attack_type] += 1
                severity_counts[SEVERITY_LEVELS[attack_type]] += 1
                alerts.append((attack_type, ip, line.strip()))

                mitre = MITRE_MAPPING.get(attack_type)
                if mitre:
                    print(
                        f"[MITRE Reference] {mitre['id']} - {mitre['name']}"
                    )

                detected_threat = True
                break
        if detected_threat:
            break

print("\n===== IP ANALYSIS =====")

for ip, count in ip_addresses.items():
    print(f"{ip}: {count} requests")
print("\n===== SUSPICIOUS IP DETECTION =====")

suspicious_ips = []

for ip, count in ip_addresses.items():
    if count > REQUEST_THRESHOLD:
        suspicious_ips.append(ip)
        severity_counts[SEVERITY_LEVELS["Suspicious IP"]] += 1
        print(f"[WARNING] {ip} generated {count} requests")
    else:
        print(f"[INFO] {ip} generated {count} requests")
print("\n===== NORMAL ACTIVITY ANALYSIS =====")

for line in logs:
    ip_match = re.search(r'^(\S+)', line)
    status_match = re.search(r'"\s+(\d{3})\s+', line)

    if not ip_match:
        continue

    ip = ip_match.group(1)
    status_code = status_match.group(1) if status_match else ""

    decoded_line = unquote(line)

    is_attack = any(
        re.search(pattern, decoded_line, re.IGNORECASE)
        for patterns in suspicious_patterns.values()
        for pattern in patterns
    )

    if is_attack:
        continue

    if ip in suspicious_ips:
        continue

    if status_code.startswith(("4", "5")):
        continue

    if re.search(r'POST\s+/login', line, re.IGNORECASE) and re.search(r'\s(401|403)\s', line):
        continue

    normal_activity_count += 1
    severity_counts["LOW"] += 1
print("\n===== TIME-BASED BRUTE FORCE DETECTION =====")

brute_force_ips = []

for ip, timestamps in failed_login_times.items():
    timestamps.sort()

    for i in range(len(timestamps)):
        window_attempts = [
            t for t in timestamps
            if 0 <= (t - timestamps[i]).total_seconds() <= TIME_WINDOW_SECONDS
        ]

        if len(window_attempts) >= FAILED_LOGIN_THRESHOLD:
            brute_force_ips.append(ip)
            severity_counts[SEVERITY_LEVELS["Brute Force"]] += 1

            mitre = MITRE_MAPPING.get("Brute Force")
            if mitre:
                print(
                    f"[MITRE Reference] {mitre['id']} - {mitre['name']}"
                )
            print(
                f"[WARNING] Possible Brute Force Activity "
                f"from {ip}: {len(window_attempts)} attempts "
                f"within {TIME_WINDOW_SECONDS} seconds"
            )
            break

if not brute_force_ips:
    print("No time-based Brute Force activity detected.")
    print("\n===== IP BLOCKING SIMULATION =====")

if brute_force_ips:
    for ip in brute_force_ips:
        print(
            f"[SIMULATION] IP {ip} "
            f"would be blocked due to Brute Force activity."
        )
else:
    print("No IPs selected for blocking.")
print("\n===== HTTP STATUS CODE ANALYSIS =====")

for code, count in status_codes.items():
    print(f"HTTP {code}: {count} requests")
print("\n===== THREAT DETECTION =====")

for attack_type, ip, line in alerts:
    print(f"[ALERT] {attack_type} detected from {ip}")
    print(line)

print("\n===== SEVERITY CLASSIFICATION =====")
for level in ("HIGH", "MEDIUM", "LOW"):
    print(f"{level}: {severity_counts[level]}")

print("\n===== SECURITY SUMMARY =====")
print(f"Total SQL Injection alerts: {threat_counts['SQL Injection']}")
print(f"Total XSS alerts: {threat_counts['XSS']}")
total_security_alerts = len(alerts) + len(brute_force_ips)
print(f"Total security alerts: {total_security_alerts}")
print(f"Total Normal Activity: {normal_activity_count}")
# Generate Security Report

with open("security_report.txt", "w") as report:

    report.write("===== BLUE TEAM SECURITY REPORT =====\n\n")

    report.write(f"Total log lines: {len(logs)}\n")

    report.write("\n===== IP ANALYSIS =====\n")

    for ip, count in ip_addresses.items():
        report.write(f"{ip}: {count} requests\n")

    report.write("\n===== SUSPICIOUS IP DETECTION =====\n")

    if suspicious_ips:
        for ip in suspicious_ips:
            report.write(
                f"[WARNING] {ip} generated "
                f"{ip_addresses[ip]} requests\n"
            )
    else:
        report.write("No suspicious IPs detected.\n")

    report.write("\n===== TIME-BASED BRUTE FORCE DETECTION =====\n")

    if brute_force_ips:
        for ip in brute_force_ips:
            report.write(
                f"[WARNING] Possible Brute Force Activity "
                f"from {ip}: {FAILED_LOGIN_THRESHOLD} or more attempts "
                f"within {TIME_WINDOW_SECONDS} seconds\n"
            )

            mitre = MITRE_MAPPING.get("Brute Force")
            if mitre:
                report.write(
                    f"[MITRE Reference] {mitre['id']} - {mitre['name']}\n"
                )
    else:
        report.write("No time-based Brute Force activity detected.\n")
    report.write("\n===== IP BLOCKING SIMULATION =====\n")

    if brute_force_ips:
        for ip in brute_force_ips:
            report.write(
                f"[SIMULATION] IP {ip} would be blocked "
                f"due to Brute Force activity.\n"
            )
    else:
        report.write("No IPs selected for blocking.\n")
    report.write("\n===== HTTP STATUS CODES =====\n")

    for code, count in status_codes.items():
        report.write(f"HTTP {code}: {count} requests\n")

    report.write("\n===== HTTP ERROR DETECTION =====\n")

    if http_errors:
        for code, count in http_errors.items():
            report.write(
                f"[WARNING] HTTP {code}: {count} errors\n"
            )
    else:
        report.write("No HTTP errors detected.\n")

    report.write("\n===== THREAT SUMMARY =====\n")
    report.write(f"Total Normal Activity: {normal_activity_count}\n")

    report.write(
        f"SQL Injection alerts: {threat_counts['SQL Injection']}\n"
    )

    report.write(
        f"XSS alerts: {threat_counts['XSS']}\n"
    )

    total_security_alerts = len(alerts) + len(brute_force_ips)

    report.write(
        f"Total security alerts: {total_security_alerts}\n"
    )

    report.write("\n===== SEVERITY CLASSIFICATION =====\n")

    for level in ("HIGH", "MEDIUM", "LOW"):
        report.write(f"{level}: {severity_counts[level]}\n")

    report.write("\n===== DETECTED ALERTS =====\n")

    if alerts:
        for attack_type, ip, line in alerts:
            report.write(f"\n[ALERT] {attack_type} from {ip}\n")

            mitre = MITRE_MAPPING.get(attack_type)
            if mitre:
                report.write(
                    f"[MITRE Reference] {mitre['id']} - {mitre['name']}\n"
                )

            if attack_type == "SQL Injection":
                report.write(
                    "Note: T1190 applies only when the context involves "
                    "exploitation of a public-facing application.\n"
                )

            report.write(line + "\n")
    else:
        report.write("No SQL Injection or XSS patterns detected.\n")

print("\nSecurity report saved: security_report.txt")
