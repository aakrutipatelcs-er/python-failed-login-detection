# Python-Based Failed Login Detection System

A Python-based cybersecurity tool that analyses authentication logs, detects repeated failed login attempts from suspicious IP addresses, and generates CSV security reports.

## 1. Project Overview

The Python-Based Failed Login Detection System is developed to monitor authentication log files and identify potentially suspicious login activities.

The system analyses login events, validates timestamps and IP addresses, counts failed authentication attempts, and generates security alerts when an IP address exceeds a defined failed login threshold.

## 2. Key Features

- **Authentication Log Parsing:** Extracts timestamps, login status, usernames, and IP addresses.
- **Log Validation:** Identifies invalid log records, timestamps, and IP addresses.
- **Failed Login Monitoring:** Counts unsuccessful login attempts by IP address.
- **Suspicious Activity Detection:** Detects 5 or more failed login attempts from the same IP within 10 minutes.
- **Security Alerts:** Generates HIGH severity alerts for detected suspicious activity.
- **CSV Reporting:** Exports failed login summaries and security alerts.
- **Timestamp Sorting:** Processes valid authentication records in chronological order.

## 3. Technologies Used

- Python 3
- Regular Expressions (`re`)
- Datetime (`datetime`)
- Collections (`defaultdict`, `deque`)
- CSV (`csv`)
- IP Address Validation (`ipaddress`)
- File Handling (`pathlib`)

## 4. Project Structure

```text
python-failed-login-detection/
│
├── reports/
├── screenshots/
├── tests/
├── auth.txt
├── main.py
├── README.md
└── .gitignore
```

## 5. Detection Logic

The system uses a threshold-based detection mechanism.

**Detection Rule:**

- Failed login attempts are grouped by IP address.
- A sliding time window of 10 minutes is maintained.
- If an IP address records 5 or more failed attempts within that window, a HIGH severity security alert is generated.
- Successful login attempts are excluded from failed login detection.

## 6. Sample Authentication Log

```text
2026-12-27T10:00:00Z FAILED user=admin ip=192.168.1.10
2026-12-27T10:01:00Z FAILED user=admin ip=192.168.1.10
2026-12-27T10:02:00Z FAILED user=root ip=192.168.1.10
2026-12-27T10:03:00Z FAILED user=admin ip=192.168.1.10
2026-12-27T10:04:00Z FAILED user=test ip=192.168.1.10
```

## 7. How to Run the Project

**Prerequisites:**

- Python 3 installed.
- Basic command-line knowledge.

**Step 1: Clone the repository**

```bash
git clone https://github.com/YOUR-USERNAME/python-failed-login-detection.git
```

**Step 2: Navigate to the project directory**

```bash
cd python-failed-login-detection
```

**Step 3: Run the program**

```bash
python main.py
```

The program reads authentication records from `auth.txt`, analyses the login attempts, displays suspicious activities, and generates CSV reports inside the `reports` directory.

## 8. Generated Reports

The system generates two CSV files:

| Report                | Description                                 |
| --------------------- | ------------------------------------------- |
| `login_summary.csv`   | Total failed login attempts per IP address  |
| `security_alerts.csv` | Details of detected suspicious IP addresses |


## 9. Learning Outcomes

- Understanding authentication log analysis.
- Applying Python for cybersecurity automation.
- Learning IP address validation and log parsing.
- Implementing threshold-based suspicious activity detection.
- Generating security reports using Python.
- Understanding foundational security monitoring concepts.

## 10. Future Improvements

- Real-time authentication log monitoring.
- Windows Event Log integration.
- IP-based threat intelligence integration.
- Configurable detection thresholds.
- Automated email security alerts.
- Graphical dashboard for security monitoring.

## 11. Disclaimer

This project is intended for educational and cybersecurity learning purposes. Analyse only authentication logs from systems you own or have explicit permission to monitor.

## Author

Aakruti Patel

## Cybersecurity | Python | Security Monitoring
