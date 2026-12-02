# LogWatch — Security Log Analyzer

![Python](https://img.shields.io/badge/Python-3.14-blue?logo=python)
![Testing](https://img.shields.io/badge/Tests-5%20Passed-success?logo=pytest)
![License](https://img.shields.io/badge/License-MIT-green)

**LogWatch** is a Python-based security log analysis tool that detects suspicious authentication activity and identifies potential brute-force attacks.

The project demonstrates practical skills in Python programming, cybersecurity fundamentals, log analysis, and automated testing.

## Project Overview

LogWatch analyzes authentication logs to identify repeated failed login attempts, suspicious IP addresses, and targeted usernames.

## Application Preview

![LogWatch Terminal Output](Screenshots/logwatch-output.png)

## Features

- **Log Parsing:** Extracts timestamps, usernames, IP addresses, and authentication status using regular expressions.
- **Failed Login Analysis:** Counts failed authentication attempts by IP address.
- **Suspicious IP Detection:** Flags IP addresses that exceed a configurable failure threshold.
- **Targeted Username Detection:** Identifies usernames frequently targeted by failed login attempts.
- **Brute-Force Detection:** Detects repeated failed login attempts within a configurable time window.
- **CSV Reporting:** Generates structured security analysis reports.
- **Automated Testing:** Uses pytest to verify core application functionality.

## Technologies

| Technology          | Purpose                    |
| ------------------- | -------------------------- |
| Python              | Core programming language  |
| Regular Expressions | Log parsing                |
| Collections         | Counting failed attempts   |
| DateTime            | Timestamp processing       |
| CSV                 | Security report generation |
| Pytest              | Automated testing          |
| Git & GitHub        | Version control            |

## Project Structure

```text
LogWatch/
├── Logs/
│   └── auth.log
├── Reports/
├── Screenshots/
│   └── logwatch-output.png
├── src/
│   └── main.py
├── Tests/
│   └── test_logwatch.py
├── README.md
├── LICENSE
└── .gitignore
```

## Installation and Usage

### 1. Clone the repository

```bash
git clone https://github.com/yassmine88/LogWatch-Security-Log-Analyzer.git
cd LogWatch-Security-Log-Analyzer
```

### 2. Run the analyzer

```bash
python src/main.py
```

### 3. Run automated tests

Install pytest if necessary:

```bash
python -m pip install pytest
```

Then execute:

```bash
python -m pytest -v
```

## Example Detection

```text
[WARNING] 192.168.1.50 - 3 failed attempts
[ALERT] 192.168.1.50 - 3 failed attempts within 5 minutes
```

## Learning Objectives

This project was developed to strengthen practical knowledge of:

- Python programming and modular code.
- Cybersecurity fundamentals.
- Authentication log analysis.
- Brute-force attack detection.
- Automated software testing.
- Git and GitHub workflows.

## Future Improvements

- Support additional log formats.
- Add graphical data visualization.
- Implement real-time log monitoring.
- Export more detailed security reports.

## Disclaimer

LogWatch is an educational security log analysis project. Its detection rules are illustrative and do not constitute a production intrusion detection system.

## Author

**Yassmine Abdennadher**

Computer Engineering Student | Cybersecurity Enthusiast

[GitHub Profile](https://github.com/yassmine88)
