# NetPulse SOC: Network Traffic Analysis & Threat Detection

A dark-themed web platform for monitoring network traffic, analyzing packet captures, and detecting attacks. It combines rule-based detection with a machine-learning model (Isolation Forest), maps alerts to **MITRE ATT&CK** techniques, and exports **PDF and CSV reports**.

![Home](screenshots/home_1.png)
![Home carousel](screenshots/home_2.png)

## Features

### Live Capture
- Real-time packet capture with Scapy, streamed to the browser over Socket.IO every second
- Tracks total packets, packets/sec, bandwidth, active connections, a 60-second traffic timeline, protocol distribution and top destination ports
- **Simulated traffic mode** (including SYN flood and port scan bursts) runs automatically when Npcap or admin rights are unavailable, so the app can be demoed on any machine
- Export a structured **PDF report** of the live session

![Live capture](screenshots/live-capture.png)

### PCAP Analysis
- Drag-and-drop upload of `.pcap`, `.pcapng` and `.cap` files (up to 100 MB)
- Summary of packets, data size, duration and average packet size
- Traffic timeline, protocol breakdown, top destination ports, packet-size distribution, and top source and destination IPs
- Detected threats listed per capture, with a downloadable **PDF report**

![PCAP analysis](screenshots/pcap-analysis-1.png)
![PCAP analysis details](screenshots/pcap-analysis-2.png)

### Hybrid Threat Detection
Every one-second traffic window is analyzed per source IP by two engines:

| Engine | Detects | MITRE ATT&CK |
|---|---|---|
| Rule-based | DoS flood (1500+ packets/s), SYN flood (250+ SYN/s), port scan (20+ ports probed in 1s) | T1498, T1499.001, T1046 |
| ML (Isolation Forest, 200 trees) | Unusual sources the fixed rules miss, such as slow scans and host sweeps | T1046, T1018, T1498, T1499.001 |

The model is trained on 6,000 synthetic samples of normal traffic and scores six per-source features: packets/s, bytes, SYN count, unique ports, unique hosts and average packet size. Alerts use a 10-second cooldown to avoid duplicates, and each one is tagged `rule`, `ml` or `rule+ml`. If scikit-learn is missing, the rules keep working.

### Incident Management
- All alerts are stored in SQLite
- Search by IP, message or source; filter by severity, type and review status
- Mark alerts reviewed or reopened, bulk-review, and clear reviewed alerts
- Export the incident log as **CSV**

![Incidents](screenshots/incidents.png)

### Security
- Login and signup with bcrypt-hashed passwords, password rules and a strength meter
- Login rate-limiting after repeated failed attempts
- CSRF token validation on state-changing requests

![Login](screenshots/login.png)

## Tech Stack

- **Languages:** Python 3, JavaScript (ES6+), HTML5/Jinja2, CSS3, SQL (SQLite)
- **Backend:** Flask, Flask-SocketIO, SQLite3
- **Packet processing:** Scapy (`AsyncSniffer`, `PcapReader`)
- **Machine learning:** scikit-learn (`IsolationForest`), NumPy
- **Reporting:** ReportLab (PDF), Python `csv`
- **Security:** bcrypt, CSRF tokens
- **Frontend:** Socket.IO client, Chart.js, custom dark-theme CSS

## Project Structure

```
network-traffic-analysis/
├── main.py                # Routes, CSRF, Socket.IO handlers, exports
├── requirements.txt
├── core/
│   ├── auth.py            # Signup/login, bcrypt, rate limiting
│   ├── capture.py         # Live capture engine with simulated fallback
│   ├── db.py              # SQLite alert storage and queries
│   ├── detection.py       # Rule-based detection, MITRE mapping
│   ├── ml_detection.py    # Isolation Forest model
│   ├── packets.py         # Packet parsing and traffic simulator
│   ├── pcap_analysis.py   # Streaming PCAP analyzer
│   └── report.py          # PDF report builder
├── static/                # CSS and JavaScript
├── templates/             # HTML pages
└── screenshots/
```

## Getting Started

**Requirements:** Python 3.10+. For real packet capture on Windows, install [Npcap](https://npcap.com) and run the terminal as Administrator. Without it, the app uses simulated traffic.

```bash
git clone https://github.com/dishaHK/network-traffic-analysis.git
cd network-traffic-analysis
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python main.py
```

Open **http://127.0.0.1:5000**, create an account, and log in. To try PCAP analysis, upload any `.pcap` file, for example one you captured with Wireshark.

## Author

Disha Harshini K | [LinkedIn](https://www.linkedin.com/in/disha-harshini-k)