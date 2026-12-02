

import sys
from pathlib import Path

# Allow Python to find main.py inside src/
sys.path.insert(
    0,
    str(Path(__file__).resolve().parent.parent / "src")
)

# Import functions from main.py
from main import (
    parse_log_line,
    detect_suspicious_ips,
    detect_targeted_users,
    detect_brute_force,
    generate_csv_report
)



def test_parse_log_line():
    """Test whether a log entry is parsed correctly."""

    log = (
        "2026-12-01 08:31:45 FAILED "
        "Login failed for user admin from 192.168.1.50"
    )

    result = parse_log_line(log)

    assert result is not None
    assert result["date"] == "2026-12-01"
    assert result["time"] == "08:31:45"
    assert result["status"] == "FAILED"
    assert result["username"] == "admin"
    assert result["ip"] == "192.168.1.50"


from main import detect_suspicious_ips


def test_detect_suspicious_ips():
    """Test detection of IPs with repeated failed attempts."""

    logs = [
        {"ip": "192.168.1.50", "status": "FAILED"},
        {"ip": "192.168.1.50", "status": "FAILED"},
        {"ip": "192.168.1.50", "status": "FAILED"},
        {"ip": "10.0.0.15", "status": "FAILED"},
        {"ip": "10.0.0.15", "status": "FAILED"},
        {"ip": "192.168.1.10", "status": "INFO"}
    ]

    ip_counts, suspicious_ips = detect_suspicious_ips(
        logs,
        threshold=3
    )

    assert ip_counts["192.168.1.50"] == 3
    assert ip_counts["10.0.0.15"] == 2

    assert "192.168.1.50" in suspicious_ips
    assert "10.0.0.15" not in suspicious_ips


from main import detect_targeted_users


def test_detect_targeted_users():
    """Test counting failed login attempts per username."""

    logs = [
        {"username": "admin", "status": "FAILED"},
        {"username": "admin", "status": "FAILED"},
        {"username": "admin", "status": "FAILED"},
        {"username": "root", "status": "FAILED"},
        {"username": "root", "status": "FAILED"},
        {"username": "yassmine", "status": "INFO"}
    ]

    targeted_users = detect_targeted_users(logs)

    assert targeted_users["admin"] == 3
    assert targeted_users["root"] == 2
    assert "yassmine" not in targeted_users


def test_detect_brute_force():
    """Test detection of repeated failed logins within 5 minutes."""

    logs = [
        {
            "date": "2026-12-01",
            "time": "08:30:00",
            "status": "FAILED",
            "ip": "192.168.1.50"
        },
        {
            "date": "2026-12-01",
            "time": "08:31:00",
            "status": "FAILED",
            "ip": "192.168.1.50"
        },
        {
            "date": "2026-12-01",
            "time": "08:33:00",
            "status": "FAILED",
            "ip": "192.168.1.50"
        },
        {
            "date": "2026-12-01",
            "time": "10:30:00",
            "status": "FAILED",
            "ip": "10.0.0.15"
        }
    ]

    brute_force_ips = detect_brute_force(logs)

    assert "192.168.1.50" in brute_force_ips
    assert "10.0.0.15" not in brute_force_ips



import csv


def test_generate_csv_report(tmp_path):
    """Test CSV report generation."""

    ip_counts = {
        "192.168.1.50": 3,
        "10.0.0.15": 2
    }

    suspicious_ips = {
        "192.168.1.50": 3
    }

    brute_force_ips = {
        "192.168.1.50": 3
    }

    targeted_users = {
        "admin": 3,
        "root": 2
    }

    output_file = tmp_path / "security_report.csv"

    generate_csv_report(
        ip_counts,
        suspicious_ips,
        brute_force_ips,
        targeted_users,
        output_file
    )

    assert output_file.exists()

    with open(output_file, "r", encoding="utf-8") as file:
        content = file.read()

    assert "IP SECURITY ANALYSIS" in content
    assert "TARGETED USERNAME ANALYSIS" in content
    assert "192.168.1.50" in content
    assert "admin" in content
