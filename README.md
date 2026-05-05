# 🛡️ CodeAlpha Cybersecurity Internship Projects

<div align="center">

![Python](https://img.shields.io/badge/Python-3.x-blue?style=for-the-badge&logo=python)
![Scapy](https://img.shields.io/badge/Scapy-Networking-red?style=for-the-badge)
![Cybersecurity](https://img.shields.io/badge/Domain-Cybersecurity-black?style=for-the-badge)
![Status](https://img.shields.io/badge/Status-Completed-success?style=for-the-badge)

### 👨‍💻 Developer: Ishaq Khalid
### 📂 Repository Collection: CodeAlpha Internship Tasks

</div>

---

# 📌 Overview

This repository contains multiple cybersecurity projects developed during the **CodeAlpha Cybersecurity Internship**.  
The projects focus on:

- 🌐 Network Traffic Analysis
- 🔐 Secure Code Auditing
- 🛡️ Intrusion Detection
- 📊 Packet Inspection
- 🚨 Threat Detection

All tools are written in **Python** and designed for educational and authorized security testing purposes.

---

# 📂 Included Projects

| Task | Project | Description |
|------|----------|-------------|
| Task 1 | Basic Network Sniffer | Live packet capture & protocol analysis |
| Task 2 | Secure Coding Review | Static code vulnerability scanner |
| Task 3 | Network Intrusion Detection System | Signature & anomaly-based IDS |

---

# 🌐 Task 1 — Basic Network Sniffer

## 📌 Description
A Python-based packet sniffer that captures live network traffic and parses:

- Ethernet
- IPv4
- TCP
- UDP
- ICMP
- DNS

It displays packet metadata including:
- Source/Destination IP
- Ports
- Protocol flags
- DNS queries
- Hex payloads

---

## ✨ Features

- ✅ Live packet capture using **Scapy**
- ✅ Protocol decoding
- ✅ DNS query extraction
- ✅ HTTP/HTTPS detection
- ✅ SSH/FTP detection
- ✅ BPF filtering support
- ✅ Hex dump support
- ✅ Capture statistics
- ✅ Colorized terminal output

---

## 🚀 Usage

```bash
# Capture all traffic
sudo python3 network_sniffer.py

# Capture on interface
sudo python3 network_sniffer.py -i eth0

# Filter HTTP traffic
sudo python3 network_sniffer.py -f "tcp port 80"

# Capture DNS traffic
sudo python3 network_sniffer.py -f "udp port 53"

# Capture limited packets
sudo python3 network_sniffer.py -c 100

# List interfaces
sudo python3 network_sniffer.py --list
```

---

## 📋 Sample Output

```text
[#1] 14:32:01.123
[IP] 192.168.1.5 → 8.8.8.8 proto=UDP ttl=64
[UDP] :52341 → :53
[DNS Query] → www.google.com.
```

---

# 🔐 Task 2 — Secure Coding Review

## 📌 Description

A command-line static analysis tool that scans Python source code for common security vulnerabilities using regex-based pattern matching.

Each finding includes:
- Severity
- CWE Mapping
- Vulnerability description
- Remediation advice

---

## 🔍 Detected Vulnerabilities

| Rule | Vulnerability | Severity | CWE |
|------|---------------|----------|-----|
| SC-001 | eval() usage | CRITICAL | CWE-78 |
| SC-002 | exec() usage | CRITICAL | CWE-78 |
| SC-003 | subprocess shell=True | CRITICAL | CWE-78 |
| SC-004 | pickle deserialization | CRITICAL | CWE-502 |
| SC-005 | os.system() | HIGH | CWE-78 |
| SC-006 | MD5 hashing | HIGH | CWE-327 |
| SC-007 | SHA1 hashing | MEDIUM | CWE-327 |
| SC-008 | insecure random | HIGH | CWE-338 |
| SC-009 | SQL concatenation | CRITICAL | CWE-89 |
| SC-010 | hardcoded credentials | HIGH | CWE-798 |
| SC-011 | debug mode enabled | MEDIUM | CWE-215 |
| SC-012 | assert misuse | MEDIUM | CWE-617 |
| SC-013 | path traversal | HIGH | CWE-22 |
| SC-014 | unsafe yaml.load() | HIGH | CWE-502 |
| SC-015 | requests verify=False | MEDIUM | CWE-295 |

---

## 🚀 Usage

```bash
# Scan Python file
python3 secure_code_review.py app.py

# Save report
python3 secure_code_review.py app.py --report report.txt
```

---

## 📊 Sample Output

```text
[1] 🔴 Use of eval() (SC-001)

Severity : CRITICAL
CWE      : CWE-78
Line     : 97

Fix:
Use ast.literal_eval() instead of eval().
```

---

# 🛡️ Task 3 — Network Intrusion Detection System (NIDS)

## 📌 Description

A Python-based **Network Intrusion Detection System** that monitors live traffic for suspicious activity using:

- ✅ Signature-based detection
- ✅ Real-time anomaly detection
- ✅ Packet inspection
- ✅ Traffic monitoring
- ✅ JSON alert logging

---

# 🚨 Detection Rules

| Rule | Threat | Severity |
|------|---------|----------|
| NIDS-001 | NULL Scan | HIGH |
| NIDS-002 | XMAS Scan | HIGH |
| NIDS-003 | FIN Scan | MEDIUM |
| NIDS-004 | SQL Injection | CRITICAL |
| NIDS-005 | XSS Payload | HIGH |
| NIDS-006 | Command Injection | CRITICAL |
| NIDS-007 | SSH Brute Force | HIGH |
| NIDS-008 | FTP Login | MEDIUM |
| NIDS-009 | Telnet Traffic | HIGH |
| NIDS-010 | IRC Traffic | MEDIUM |
| NIDS-011 | Trojan Ports | HIGH |
| NIDS-012 | Large ICMP Packet | MEDIUM |
| NIDS-013 | DNS Tunneling | MEDIUM |
| NIDS-014 | Large Outbound Packet | HIGH |

---

## ⚡ Anomaly Detection

### SYN Flood / Port Scan Detection
Triggers when:
- A single IP sends ≥20 SYN packets within 5 seconds

---

## 🚀 Usage

```bash
# Monitor all interfaces
sudo python3 nids.py

# Monitor specific interface
sudo python3 nids.py -i eth0

# Save alerts to custom log
sudo python3 nids.py --log alerts.log

# Monitor only HTTP traffic
sudo python3 nids.py -f "tcp port 80"

# Capture limited packets
sudo python3 nids.py -c 1000

# List interfaces
sudo python3 nids.py --list
```

---

## 📄 Alert Log Format

```json
{
  "timestamp": "2025-01-15 14:32:01",
  "rule_id": "NIDS-004",
  "name": "Possible SQL Injection",
  "severity": "CRITICAL",
  "src": "192.168.1.100:54321",
  "dst": "192.168.1.1:80",
  "proto": "TCP"
}
```

---

# 📁 Repository Structure

```text
CodeAlpha_Cybersecurity_Projects/
│
├── Task1_NetworkSniffer/
│   ├── network_sniffer.py
│   └── README.md
│
├── Task2_SecureCodingReview/
│   ├── secure_code_review.py
│   ├── sample_code/
│   └── README.md
│
├── Task3_NetworkIDS/
│   ├── nids.py
│   └── README.md
│
└── README.md
```

---

# 🛠 Requirements

Install required dependency:

```bash
pip install scapy
```

---

# 🔧 Extending the IDS

Add custom rules inside `RULES` list:

```python
("NIDS-015", "Custom Rule", "HIGH",
 "Custom detection description",
 lambda p: TCP in p and p[TCP].dport == 1337)
```

---

# ⚠️ Legal Disclaimer

These projects are developed strictly for:

- Educational purposes
- Ethical hacking labs
- Authorized testing environments

Do NOT use these tools on:
- Public networks
- Unauthorized systems
- Third-party infrastructure

Unauthorized monitoring or scanning may violate cybersecurity laws including CFAA and local regulations.

---

# 🎯 Skills Demonstrated

- Packet Analysis
- Network Monitoring
- Intrusion Detection
- Secure Coding Practices
- Static Analysis
- Threat Detection
- Python Security Tooling
- Scapy Networking

---

# ⭐ Acknowledgements

Special thanks to **CodeAlpha** for providing the cybersecurity internship opportunity and practical security-focused projects.

---

<div align="center">

## 🚀 Cybersecurity • Python • Networking • Ethical Hacking

⭐ Star this repository if you found it useful.

</div>
