# Blue Team Log Analyzer

## Project Overview

A Python-based Blue Team security tool that analyzes Apache web server logs, detects suspicious activity, identifies potential attacks, and generates security reports.

This project is part of my practical Cybersecurity Analyst and Blue Team learning journey.

## Features

- IP Address Analysis
- Suspicious IP Detection
- SQL Injection Pattern Detection
- Cross-Site Scripting (XSS) Detection
- HTTP Status Code Analysis
- HTTP Error Detection (4xx and 5xx)
- Brute Force Detection
- Time-Based Brute Force Detection
- IP Blocking Simulation
- Security Severity Classification (HIGH, MEDIUM, LOW)
- Automatic Security Report Generation

## Severity Classification

The tool assigns severity levels to detected events:

| Severity | Examples |
|---|---|
| HIGH | SQL Injection, XSS, Brute Force |
| MEDIUM | Suspicious IP, HTTP Errors |
| LOW | Normal Activity |

These are educational classification rules, not production-grade risk assessments.

## Technologies Used

- Kali Linux
- Python 3
- Regular Expressions (Regex)
- Docker
- DVWA (Damn Vulnerable Web Application)
- Git and GitHub

## Project Structure

```text
Log-Analysis/
├── log_analyzer.py
├── apache-dvwa.log
├── test-logs.txt
├── suspicious-test.txt
├── http-errors-test.txt
├── brute-force-test.txt
├── severity-test.txt
├── security_report.txt
└── README.md
```

## How to Run

1. Open the project directory.
2. Configure the log file in `log_analyzer.py`.
3. Run:

```bash
python3 log_analyzer.py
```

4. View the generated report:

```bash
cat security_report.txt
```

## Detection Examples

The tool looks for suspicious patterns such as:

- SQL Injection: `UNION SELECT`
- XSS: `<script>`
- Brute Force: Multiple failed login attempts within a defined time window.
- Suspicious IP: An IP address exceeding the configured request threshold.

## MITRE ATT&CK Mapping

The tool includes educational MITRE ATT&CK references for selected detections:

| Detection | MITRE ATT&CK ID | Technique |
|---|---|---|
| SQL Injection | T1190 | Exploit Public-Facing Application |
| Brute Force | T1110 | Brute Force |
| XSS | Not assigned | Detected without a direct mapping in this tool |

**Important Notes:**

- T1190 is a contextual reference and applies only when the activity involves exploitation of a public-facing application.
- T1110 is used as a reference for Brute Force activity.
- MITRE references are educational heuristic mappings, not definitive attack attribution.
- Detected patterns do not prove that an attack was successful.

## IP Blocking Simulation

The tool identifies IP addresses associated with potential Brute Force activity and displays a simulated blocking recommendation.

**Note:** No actual firewall rules or IP blocking actions are performed.

## Important Notes

This is an educational security monitoring project based on local test logs and regular expressions.

Alerts indicate suspicious patterns, not confirmed attacks. The tool may produce false positives and does not detect every attack.

HTTP errors and severity levels are simplified educational indicators.

All testing is performed in a controlled local lab environment.

## Author

Hashim

## Learning Objectives

- Blue Team Fundamentals
- Security Monitoring
- Apache Log Analysis
- Threat Detection
- Brute Force Detection
- Incident Analysis
- Security Reporting
