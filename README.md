# LogWatch — Security Log Analyzer

LogWatch is a Python-based security log analysis tool designed to identify suspicious authentication activity and potential brute-force attacks.

## Features

- **Log Parsing:** Extracts timestamps, usernames, IP addresses, and authentication status using regular expressions.
- **Failed Login Analysis:** Counts failed login attempts by IP address.
- **Suspicious IP Detection:** Flags IP addresses that exceed a configurable failure threshold.
- **Targeted Username Detection:** Identifies usernames frequently targeted by failed login attempts.
- **Brute-Force Detection:** Detects repeated failed login attempts within a configurable time window.
- **CSV Reporting:** Generates structured security analysis reports.

## Technologies

- Python
- Regular Expressions (`re`)
- CSV
- Collections (`Counter`, `defaultdict`)
- DateTime
- Pytest

## Project Structure

```text
LogWatch/
├── logs/
│   └── auth.log
├── reports/
├── src/
│   └── main.py
├── tests/
│   └── test_logwatch.py
├── README.md
└── .gitignore
```

## Installation and Usage

1. Clone the repository:

```bash
git clone YOUR_REPOSITORY_URL
cd LogWatch
```

2. Run the analyzer:

```bash
python src/main.py
```

3. Run the tests:

```bash
python -m pytest -v
```

## Example Detection

LogWatch can identify repeated failed login attempts, such as:

```text
[WARNING] 192.168.1.50 - 3 failed attempts
[ALERT] 192.168.1.50 - 3 failed attempts within 5 minutes
```

## Output

The analyzer generates a CSV report containing:

- Failed attempts per IP address.
- Suspicious IP classifications.
- Possible brute-force activity.
- Targeted usernames.

## Project Purpose

This project was developed as a practical learning exercise to strengthen skills in Python programming, cybersecurity fundamentals, log analysis, and automated testing.

# **Note:** LogWatch is an educational log-analysis project. Its detection rules are illustrative and do not constitute a production intrusion detection system.

# LogWatch-Security-Log-Analyzer

A Python-based security log analyzer that detects suspicious authentication activity and potential brute-force attempts.
