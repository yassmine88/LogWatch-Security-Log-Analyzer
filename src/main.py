
import re
from pathlib import Path
from collections import Counter
from datetime import datetime
import csv



def read_logs(file_path):
    """Read authentication logs from a file."""
    try:
        with open(file_path, "r", encoding="utf-8") as file:
            return file.readlines()

    except FileNotFoundError:
        print("Error: Log file not found.")
        return []


def parse_log_line(line):
    """Extract information from one authentication log entry."""

    pattern = (
        r"(?P<date>\d{4}-\d{2}-\d{2}) "
        r"(?P<time>\d{2}:\d{2}:\d{2}) "
        r"(?P<status>INFO|FAILED) "
        r"Login (?P<message>successful|failed) "
        r"for user (?P<username>\S+) "
        r"from (?P<ip>\d+\.\d+\.\d+\.\d+)"
    )

    match = re.search(pattern, line)

    if match:
        return match.groupdict()

    return None


def detect_suspicious_ips(parsed_logs, threshold=3):
    """Detect IP addresses with repeated failed login attempts."""

    failed_ips = [
        log["ip"]
        for log in parsed_logs
        if log["status"] == "FAILED"
    ]

    ip_counts = Counter(failed_ips)

    suspicious_ips = {
        ip: count
        for ip, count in ip_counts.items()
        if count >= threshold
    }

    return ip_counts, suspicious_ips

def detect_targeted_users(parsed_logs):
    """Count failed login attempts for each username."""

    failed_users = [
        log["username"]
        for log in parsed_logs
        if log["status"] == "FAILED"
    ]

    user_counts = Counter(failed_users)

    return user_counts


def convert_timestamp(log):
    """Convert log date and time into a datetime object."""

    timestamp = f"{log['date']} {log['time']}"

    return datetime.strptime(
        timestamp,
        "%Y-%m-%d %H:%M:%S"
    )


def detect_brute_force(parsed_logs, threshold=3, window_minutes=5):
    """Detect IP addresses with repeated failed logins within a time window."""

    failed_logs = [
        log for log in parsed_logs
        if log["status"] == "FAILED"
    ]

    # Group failed attempts by IP address
    attempts_by_ip = {}

    for log in failed_logs:
        ip = log["ip"]
        timestamp = convert_timestamp(log)

        if ip not in attempts_by_ip:
            attempts_by_ip[ip] = []

        attempts_by_ip[ip].append(timestamp)

    brute_force_ips = {}

    # Check each IP address
    for ip, timestamps in attempts_by_ip.items():

        timestamps.sort()

        for i in range(len(timestamps)):
            count = 0

            for j in range(i, len(timestamps)):
                time_difference = (
                    timestamps[j] - timestamps[i]
                ).total_seconds()

                if time_difference <= window_minutes * 60:
                    count += 1
                else:
                    break

            if count >= threshold:
                brute_force_ips[ip] = count
                break

    return brute_force_ips




def generate_csv_report(ip_counts, suspicious_ips, brute_force_ips,
                        targeted_users, output_file):
    """Generate a CSV report containing IP and username analysis."""

    output_file.parent.mkdir(parents=True, exist_ok=True)

    with open(output_file, "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)

        # IP security analysis
        writer.writerow(["IP SECURITY ANALYSIS"])
        writer.writerow([
            "IP Address",
            "Failed Attempts",
            "Suspicious IP",
            "Possible Brute Force"
        ])

        for ip, count in ip_counts.items():
            writer.writerow([
                ip,
                count,
                "Yes" if ip in suspicious_ips else "No",
                "Yes" if ip in brute_force_ips else "No"
            ])

        # Empty row separating the two sections
        writer.writerow([])

        # Username security analysis
        writer.writerow(["TARGETED USERNAME ANALYSIS"])
        writer.writerow([
            "Username",
            "Failed Attempts"
        ])

        for username, count in targeted_users.items():
            writer.writerow([
                username,
                count
            ])

    print(f"\nCSV report generated: {output_file}")





def main():
    project_dir = Path(__file__).resolve().parent.parent
    log_file = project_dir / "logs" / "auth.log"

    logs = read_logs(log_file)

    parsed_logs = []

    for line in logs:
        parsed_data = parse_log_line(line)

        if parsed_data:
            parsed_logs.append(parsed_data)

    # Detect suspicious IP addresses
    ip_counts, suspicious_ips = detect_suspicious_ips(
        parsed_logs,
        threshold=3
    )

    # Detect targeted usernames
    targeted_users = detect_targeted_users(parsed_logs)
    brute_force_ips = detect_brute_force(parsed_logs)
    report_file = project_dir / "reports" / "security_report.csv"

    generate_csv_report(
    ip_counts,
    suspicious_ips,
    brute_force_ips,
    targeted_users,
    report_file
)
    # Display analysis
    print("\n========== LOGWATCH ==========")
    print("      SECURITY ANALYSIS")
    print("==============================")

    print(f"Total parsed entries: {len(parsed_logs)}")

    print("\nFailed attempts per IP:")

    for ip, count in ip_counts.items():
        print(f"{ip}: {count}")

    print("\nSuspicious IP addresses:")

    if suspicious_ips:
        for ip, count in suspicious_ips.items():
            print(f"[WARNING] {ip} - {count} failed attempts")
    else:
        print("No suspicious IP addresses detected.")

    
    print("\nTargeted usernames:")

    for username, count in targeted_users.items():
        print(f"{username}: {count} failed attempts")

    print("\nPossible brute-force attacks:")

    if brute_force_ips:
        for ip, count in brute_force_ips.items():
            print(f"[ALERT] {ip} - {count} failed attempts within 5 minutes")
    else:
        print("No brute-force patterns detected.")

    print("==============================\n")




if __name__ == "__main__":
    main()

