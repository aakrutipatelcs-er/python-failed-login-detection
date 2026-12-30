import re 
from datetime import datetime
from collections import defaultdict, deque
from pathlib import Path
import csv
import ipaddress

LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\S+)\s+"
    r"(?P<status>FAILED|SUCCESS)\s+"
    r"user=(?P<username>\S+)\s+"
    r"ip=(?P<ip>\S+)$"
)


def parse_log_line(line):
    match = LOG_PATTERN.match(line.strip())

    if not match:
        return None

    try:
        timestamp = datetime.fromisoformat(
            match.group("timestamp").replace("Z", "+00:00")
        )

        ip = str(ipaddress.ip_address(match.group("ip")))

        return {
            "timestamp": timestamp,
            "status": match.group("status"),
            "username": match.group("username"),
            "ip": ip
        }

    except ValueError:
        return None

# with open("auth.log", "r") as file:
#     for line in file:
#         result = parse_log_line(line)
#         print(result)

def load_logs(filename):
    events = []
    invalid_lines = []

    with open(filename, "r") as file:
        for line_number, line in enumerate(file, start=1):
            event = parse_log_line(line)

            if event is None:
                invalid_lines.append(line_number)
            else:
                events.append(event)

    # Process records in timestamp order.
    events.sort(key=lambda event: event["timestamp"])

    return events, invalid_lines

def detect_suspicious_ips(events, threshold=5, window_minutes=10):

    attempts = defaultdict(deque)
    failed_counts = defaultdict(int)
    alerts = []

    window_seconds = window_minutes * 60
    alerted_ips = set()

    for event in events:

        if event["status"] != "FAILED":
            continue

        ip = event["ip"]
        timestamp = event["timestamp"]

        failed_counts[ip] += 1

        recent_attempts = attempts[ip]

        # Remove attempts outside the time window.
        while recent_attempts:
            time_difference = (
                timestamp - recent_attempts[0]
            ).total_seconds()

            if time_difference > window_seconds:
                recent_attempts.popleft()
            else:
                break

        recent_attempts.append(timestamp)

        # Generate one alert per IP in this analysis run.
        if (
            len(recent_attempts) >= threshold
            and ip not in alerted_ips
        ):

            alerts.append({
                "ip": ip,
                "failed_attempts": len(recent_attempts),
                "first_seen": recent_attempts[0],
                "last_seen": timestamp,
                "severity": "HIGH",
                "reason": "Repeated failed login attempts"
            })

            alerted_ips.add(ip)

    return failed_counts, alerts

def generate_reports(failed_counts, alerts):

    reports_dir = Path("reports")
    reports_dir.mkdir(exist_ok=True)

    # Report 1: Failed login summary
    with open(
        reports_dir / "login_summary.csv",
        "w",
        newline=""
    ) as file:

        writer = csv.writer(file)

        writer.writerow([
            "IP Address",
            "Total Failed Attempts"
        ])

        for ip, count in sorted(failed_counts.items()):
            writer.writerow([ip, count])

    # Report 2: Security alerts
    with open(
        reports_dir / "security_alerts.csv",
        "w",
        newline=""
    ) as file:

        fieldnames = [
            "ip",
            "failed_attempts",
            "first_seen",
            "last_seen",
            "severity",
            "reason"
        ]

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()

        for alert in alerts:
            row = alert.copy()
            row["first_seen"] = row["first_seen"].isoformat()
            row["last_seen"] = row["last_seen"].isoformat()
            writer.writerow(row)

def main():

    print("=" * 50)
    print("PYTHON FAILED LOGIN DETECTION SYSTEM")
    print("=" * 50)

    events, invalid_lines = load_logs("auth.log")

    failed_counts, alerts = detect_suspicious_ips(
        events,
        threshold=5,
        window_minutes=10
    )

    print("\nTotal valid log records:", len(events))
    print("Invalid log records:", len(invalid_lines))

    print("\nFailed Login Summary:")

    for ip, count in sorted(failed_counts.items()):
        print(f"{ip}: {count} failed attempts")

    print("\nSecurity Alerts:")

    if alerts:
        for alert in alerts:
            print(
                f"[{alert['severity']}] "
                f"{alert['ip']} - "
                f"{alert['failed_attempts']} failures"
            )
    else:
        print("No suspicious activity detected.")

    generate_reports(failed_counts, alerts)

    print("\nReports generated successfully.")


if __name__ == "__main__":
    main()

