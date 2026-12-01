Blue Team Log Analyzer

Project Overview

A beginner-friendly Python tool for analyzing Apache web server logs and detecting suspicious activity.

This project is part of my Blue Team and Cybersecurity Analyst learning journey.

Features

* Analyze web server log files.
* Extract and count IP addresses.
* Detect suspicious SQL Injection patterns.
* Detect suspicious XSS patterns.
* Generate an automatic security report.
* Display threat statistics.

Technologies Used

* Kali Linux
* Python 3
* Regular Expressions (Regex)
* Docker
* DVWA (Damn Vulnerable Web Application)

Project Structure

Log-Analysis/
├── apache-dvwa.log
├── test-logs.txt
├── log_analyzer.py
├── security_report.txt
└── README.md

How to Run

1. Open the project directory.
2. Run:

python3 log_analyzer.py

3. View the generated report:

cat security_report.txt

Detection Examples

The tool checks for suspicious patterns such as:

* SQL Injection: UNION SELECT
* XSS: <script>

Sample Results

* Total log lines: 5
* SQL Injection alerts: 1
* XSS alerts: 1
* Total suspicious requests: 2

Important Notes

This is an educational detection tool based on regular expressions.

Alerts indicate suspicious patterns, not confirmed attacks. The tool may produce false positives and does not detect every attack. Testing is performed using local lab data.

Author

Hashim

Learning Objectives

* Blue Team fundamentals
* Web server log analysis
* Basic threat detection
* Security reporting
