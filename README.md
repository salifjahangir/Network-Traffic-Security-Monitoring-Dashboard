# Network Traffic Security Monitoring Dashboard

A Python-based network security analysis tool that analyzes PCAP files, detects suspicious network activity using rule-based techniques, and presents the results through an interactive security dashboard.

The project is designed to demonstrate how network packet data can be transformed into meaningful security insights using packet analysis, rule-based threat detection, and data visualization.

## Features

- Upload and analyze `.pcap` and `.pcapng` network capture files
- Extract structured information from IPv4 network packets
- Detect potential port scanning activity
- Identify traffic involving security-relevant network services
- Detect abnormal high-volume ICMP activity
- Display security alerts in a structured table
- Visualize network traffic and security findings
- View summary metrics for the analyzed capture

## Detection Capabilities

### Potential Port Scan Detection

The system identifies potential port scanning activity by tracking the number of unique destination ports contacted by a source host.

A high number of unique destination ports may indicate reconnaissance or service discovery activity.

### Security-Relevant Service Activity

The system identifies traffic directed toward selected security-relevant services, including:

- FTP — Port 21
- Telnet — Port 23
- SMB — Port 445
- RDP — Port 3389

Traffic to these services is not automatically considered malicious. It is highlighted because these services may be relevant during a security investigation.

### Abnormal ICMP Activity

The system counts ICMP traffic between source and destination hosts and generates an alert when the packet count exceeds a configurable threshold.

This can help identify unusually high volumes of ICMP traffic that may require further investigation.

## Dashboard

The Streamlit dashboard provides:

- Total packets analyzed
- Total security alerts generated
- Number of high-severity alerts
- Number of unique hosts
- Alerts by type
- Top alert-generating source IP addresses
- Protocol distribution
- Network traffic over time
- Detailed security alert table
- Top Traffic Generating IPs

## Project Architecture

```text
PCAP File
    |
    v
Packet Analysis
(analyzer.py)
    |
    v
Structured Packet Data
    |
    v
Rule-Based Detection
(detector.py)
    |
    v
Security Alerts
    |
    v
Interactive Dashboard
(app.py)
