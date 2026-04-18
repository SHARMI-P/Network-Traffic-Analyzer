# Network Traffic Analyzer & Monitoring Tool

A real-time network packet capture, analysis, and automated reporting tool built with Python and Scapy. Monitors live TCP/UDP/ICMP traffic, detects anomalies, identifies top talker IPs, and auto-generates structured PDF health reports — simulating data center network observability workflows.

---

## Features

- **Live packet capture** — captures real network traffic using Scapy across TCP, UDP, ICMP, and Ethernet layers
- **Protocol breakdown** — real-time counts of TCP / UDP / ICMP / Ethernet packets
- **Retransmission detection** — identifies repeated TCP sequence numbers indicating packet loss or network congestion
- **Traffic spike alerts** — fires automated alerts when any single IP crosses a configurable packet threshold
- **Top talker identification** — ranks top 5 IPs by traffic volume
- **Live stats dashboard** — background thread prints network health every 5 seconds during capture
- **Automated PDF report** — generates a full health report with summary, protocol stats, top IPs, alerts, and packet log

---

## Demo Output

```
========== FINAL RESULTS ==========
Total packets    : 4969
Duration         : 60s
Retransmissions  : 1730

Protocol Breakdown:
  Ethernet   : 4969
  TCP        : 4861
  UDP        : 108

Top 5 IPs by traffic:
  10.0.9.61            : 2454 packets   ← local machine
  172.217.24.131       : 657 packets    ← Google server
  142.250.193.174      : 541 packets    ← Google server
  162.159.61.3         : 194 packets    ← Cloudflare DNS
  142.251.222.142      : 160 packets    ← Google server

Alerts (8):
  [!] High retransmissions detected: 500 so far
  [!] Traffic spike from 10.0.9.61: 501 packets
  [!] Traffic spike from 172.217.24.131: 501 packets
  [!] Traffic spike from 142.250.193.174: 501 packets

[+] Report saved as: network_report.pdf
```

---

## Tech Stack

| Component | Technology |
|-----------|------------|
| Packet capture | Scapy |
| Protocol parsing | TCP/IP, UDP, ICMP, Ethernet |
| Concurrency | Python threading |
| PDF generation | ReportLab |
| Terminal output | Colorama |
| Language | Python 3 |

---

## Project Structure

```
network_analyzer/
├── analyzer.py      # Packet capture, parsing, anomaly detection
├── reporter.py      # PDF report generation
├── main.py          # Entry point, live stats, final output
└── README.md
```

---

## Installation & Usage

### Prerequisites

1. Install [Npcap](https://npcap.com/#download) (Windows only) — check **"WinPcap API-compatible mode"** during install
2. Run terminal as **Administrator** (required for packet capture)

### Install dependencies

```bash
pip install scapy psutil reportlab colorama
```

### Run

```bash
python main.py
```

Enter capture duration when prompted (60 seconds recommended). While capturing, open a browser or run `ping google.com` to generate traffic.

A `network_report.pdf` will be saved in the same folder after capture completes.

---

## How It Works

### 1. Packet Capture (`analyzer.py`)
Uses Scapy's `sniff()` function to capture live packets on the network interface. Each packet is processed in a thread-safe callback that extracts IP headers, TCP flags, sequence numbers, and payload size.

### 2. Anomaly Detection
- **Retransmissions** — tracks TCP sequence numbers in a set. A repeated sequence number indicates the sender resent a packet because no ACK was received — a sign of network congestion or packet loss.
- **Traffic spikes** — counts packets per source IP. When any IP crosses the threshold (default: 500 packets), an alert fires.

### 3. Live Monitoring Thread
A background daemon thread wakes every 5 seconds and prints current packet counts, protocol breakdown, and latest alerts — mimicking real-time network operations center (NOC) dashboards.

### 4. PDF Report (`reporter.py`)
After capture, ReportLab builds a structured PDF with color-coded tables for summary stats, protocol breakdown, top talker IPs, alerts, and a packet log of the first 50 captured packets.

---

## Key Concepts Demonstrated

- **TCP/IP protocol stack** — parsing Ethernet → IP → TCP/UDP layers
- **Network troubleshooting** — retransmission detection, spike analysis
- **Data center monitoring concepts** — top talker analysis, threshold alerting
- **Automation** — scheduled reporting without manual intervention
- **Multithreading** — concurrent capture + live stats using Python threading + locks

---

## Limitations & Future Improvements

| Current Limitation | Planned Fix |
|-------------------|-------------|
| Retransmission false positives due to Windows loopback capture | Filter using packet hash deduplication or deploy on network tap |
| Single interface capture | Add interface selection menu |
| Alert threshold hardcoded | Make configurable via CLI arguments |
| PDF only | Add HTML dashboard with charts (Plotly/Matplotlib) |
| No PCAP export | Add `.pcap` file save for Wireshark analysis |

---

## Real-World Relevance

This tool mirrors what production network monitoring systems like **Nagios**, **Zabbix**, and **NVIDIA's data center infrastructure tools** do at scale:
- Continuous traffic capture and protocol analysis
- Automated anomaly detection and alerting
- Periodic health report generation
- Top talker and bandwidth hog identification

---

## Author

**P Sharmi** — B.Tech CSE, IIIT Dharwad  
Built as part of networking systems project.