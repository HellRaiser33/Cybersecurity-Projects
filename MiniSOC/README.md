# 🛡️ Mini Security Operations Center (Mini SOC)

A Python-based Security Operations Center (SOC) web application designed to collect, analyze, and monitor security logs, detect suspicious activities, and generate severity-based security alerts through an interactive dashboard.

## 📌 Project Overview

While exploring the field of Cybersecurity, I became interested in understanding how organizations monitor security events, identify potential threats, and manage security incidents.

This motivated me to build a Mini Security Operations Center (Mini SOC) using Python.

The application provides a centralized platform for analyzing security logs, identifying suspicious authentication activities, monitoring network connectivity, managing security alerts, and visualizing security-related information through a web-based dashboard.

## ✨ Key Features

- **Multi-Format Log Analysis:** Supports log collection and parsing from CSV, JSON, JSONL, LOG, and TXT files.
- **Authentication Monitoring:** Identifies suspicious authentication activities, including repeated failed login attempts.
- **Threat Detection:** Uses rule-based detection mechanisms to identify potentially malicious activities.
- **Severity-Based Alerts:** Categorizes generated security alerts based on severity levels: CRITICAL, HIGH, MEDIUM, and LOW.
- **IP Address Analysis:** Analyzes source IP addresses associated with security events.
- **Network Monitoring:** Performs network connectivity checks using Python socket programming.
- **Interactive Dashboard:** Displays security KPIs, event distribution, incident information, and monitoring results.
- **Event Management:** Stores and retrieves security events and alerts.
- **HTML Report Generation:** Generates security reports for reviewing analyzed information.

## 🧰 Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core programming language |
| Gradio | Web-based dashboard |
| Pandas | Data processing and tabular representation |
| Plotly | Interactive charts and visualizations |
| Socket | Network connectivity checks |
| CSV | Event and log storage |
| JSON | Structured log processing |
| Pytest | Testing application functionality |

### Python Standard Libraries

- `csv` – Reading and writing CSV files.
- `json` – Processing JSON data.
- `socket` – Network communication.
- `ipaddress` – IP address validation.
- `pathlib` – File and directory management.
- `datetime` – Timestamp processing.
- `re` – Regular expression-based text parsing.

## 📂 Project Structure

```text
MiniSOC/
│
├── app.py
├── requirements.txt
│
├── soc/
│   ├── __init__.py
│   ├── config.py
│   │
│   ├── collectors/
│   │   ├── log_collector.py
│   │   └── network_collector.py
│   │
│   ├── analyzers/
│   │   ├── log_parser.py
│   │   ├── auth_detector.py
│   │   ├── ip_analyzer.py
│   │   └── network_analyzer.py
│   │
│   ├── detection/
│   │   ├── rules.py
│   │   ├── threat_engine.py
│   │   └── severity.py
│   │
│   ├── alerts/
│   │   ├── alert_manager.py
│   │   └── tcp_alert_sender.py
│   │
│   ├── storage/
│   │   ├── event_store.py
│   │   └── report_generator.py
│   │
│   └── monitoring/
│       └── scheduler.py
│
├── sample_logs/
├── data/
├── logs/
├── reports/
└── tests/
```

## 🖥️ Dashboard Modules

The application provides the following dashboard sections:

### 1. Command Center
- Displays overall security metrics.
- Shows total events analyzed.
- Displays total incidents and critical alerts.
- Visualizes security event distribution and alert severity.

### 2. Log Intelligence
- Upload security log files.
- Parse and analyze supported log formats.
- Identify suspicious authentication activities.
- Generate security alerts based on detection rules.

### 3. Network Watch
- Validate IPv4 and IPv6 addresses.
- Perform network connectivity checks.
- Check connectivity to specified ports.

### 4. Incident Center
- View generated security alerts.
- Monitor alert severity.
- Review suspicious activities and incident details.

### 5. Event Repository
- Store and retrieve analyzed security events.
- Review event details, timestamps, usernames, and source IP addresses.

## ⚙️ Installation and Setup

### Prerequisites

- Python 3.10 or later (recommended).
- Google Colab or a local Python environment.
- Git (optional, for cloning the repository).

### Step 1: Clone the Repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd MiniSOC
```

Replace `YOUR_GITHUB_REPOSITORY_URL` with your actual GitHub repository URL.

### Step 2: Install Dependencies

```bash
pip install -r requirements.txt
```

### Step 3: Launch the Application

If running in Google Colab:

```python
import sys
sys.path.insert(0, "/content/MiniSOC")

import app

app.demo.launch(share=True)
```

If running locally, use the application's configured launch entry point in `app.py`.

### Step 4: Access the Dashboard

Open the Gradio URL generated after launching the application.

You can now upload security logs, analyze events, monitor alerts, and explore the dashboard.

## 🧪 Sample Log Testing

The project includes a `sample_logs/` directory for testing log analysis functionality.

Example CSV log record:

```csv
timestamp,source_ip,event_type,username,port
2026-11-26T09:00:00,192.168.1.10,LOGIN_SUCCESS,admin,22
2026-11-26T09:01:00,192.168.1.20,LOGIN_FAILED,admin,22
2026-11-26T09:01:15,192.168.1.20,LOGIN_FAILED,admin,22
2026-11-26T09:01:30,192.168.1.20,LOGIN_FAILED,admin,22
```

The application processes these records and evaluates them against the configured security detection rules.

Repeated failed authentication attempts can be used to test brute-force detection.

## 🔍 Detection Methodology

The Mini SOC uses rule-based threat detection.

The general detection workflow is:

1. Collect security logs from uploaded files.
2. Parse and normalize log records.
3. Analyze authentication activity and source IP addresses.
4. Evaluate events against configured detection rules.
5. Generate alerts when suspicious activity meets the defined conditions.
6. Assign severity levels to generated alerts.
7. Store events and alerts for dashboard visualization.

**Note:** Detection results depend on the configured rules and thresholds. This project is intended as a learning and demonstration platform, not a replacement for an enterprise-grade SIEM or SOC solution.

## 🚀 Future Enhancements

Potential improvements for future versions include:

- Real-time log monitoring and continuous event collection.
- Integration with external threat intelligence APIs.
- Geolocation-based IP analysis.
- Additional attack detection rules.
- Email notifications for critical security alerts.
- Authentication and role-based dashboard access.
- Database integration for scalable event storage.
- Advanced security analytics and reporting.
- Automated incident response workflows.

## 🎯 Learning Outcomes

Through this project, I gained practical experience with:

- Python programming and Object-Oriented Programming (OOP).
- File handling and processing multiple log formats.
- Socket programming and network connectivity.
- Security event analysis and threat detection.
- Rule-based alert generation and severity classification.
- Data storage and management.
- Building interactive web applications using Gradio.
- Data visualization using Pandas and Plotly.
- Modular project architecture and software integration.

## ⚠️ Disclaimer

This project is developed strictly for educational and cybersecurity learning purposes.

The application analyzes supplied log data and performs network connectivity checks. Only use network monitoring functionality on systems and services you own or have explicit authorization to test.

The detection mechanisms are rule-based and should not be considered a complete or guaranteed method of identifying cyberattacks.

## 👨‍💻 Author

**Prasad Nikam**

LinkedIn: https://www.linkedin.com/in/prasad-nikam-b86b3324b/

---

⭐ If you find this project interesting, feel free to explore the repository and share your feedback!

**Built with Python | Focused on Cybersecurity | Learning by Building**
