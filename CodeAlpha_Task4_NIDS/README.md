# 🛡️ CodeAlpha Task 4 — Network Intrusion Detection System (NIDS)

> **CodeAlpha Cybersecurity Internship**  
> Developer: Ishaq | GitHub Repo: `CodeAlpha_NetworkIDS`

---

## 📌 Overview
A Python-based Network Intrusion Detection System (NIDS) that monitors live network traffic for suspicious and malicious activity using **14 signature-based rules** plus **real-time anomaly detection** (SYN flood/port scan detection). All alerts are logged to a JSON-line file for post-analysis.

## 🚨 Detection Capabilities

### Signature Rules
| Rule         | Threat                              | Severity |
|--------------|-------------------------------------|----------|
| NIDS-001     | NULL Scan (stealth recon)           | HIGH     |
| NIDS-002     | XMAS Scan (port fingerprinting)     | HIGH     |
| NIDS-003     | FIN Scan (stealth)                  | MEDIUM   |
| NIDS-004     | SQL Injection in HTTP               | CRITICAL |
| NIDS-005     | XSS in HTTP payload                 | HIGH     |
| NIDS-006     | Command Injection / Webshell        | CRITICAL |
| NIDS-007     | SSH Brute-Force SYN packets         | HIGH     |
| NIDS-008     | FTP login (plaintext protocol)      | MEDIUM   |
| NIDS-009     | Telnet connection (insecure)        | HIGH     |
| NIDS-010     | IRC traffic (botnet C2 indicator)   | MEDIUM   |
| NIDS-011     | Known trojan/backdoor ports         | HIGH     |
| NIDS-012     | Large ICMP (tunnelling/PoD)         | MEDIUM   |
| NIDS-013     | DNS tunnelling (long subdomains)    | MEDIUM   |
| NIDS-014     | Large outbound packet (exfil)       | HIGH     |

### Anomaly Detection
- **SYN Flood / Port Scan**: Fires when a single IP sends ≥20 SYN packets within 5 seconds

## 🛠 Requirements
```bash
pip install scapy
```

## 🚀 Usage
```bash
# Monitor all interfaces
sudo python3 nids.py

# Monitor specific interface
sudo python3 nids.py -i eth0

# Save alerts to custom file
sudo python3 nids.py --log /var/log/nids_alerts.log

# Monitor only HTTP traffic
sudo python3 nids.py -f "tcp port 80"

# Capture 1000 packets then exit
sudo python3 nids.py -c 1000

# List interfaces
sudo python3 nids.py --list
```

## 📄 Alert Log Format
Alerts are written to `nids_alerts.log` in JSON Lines format:
```json
{"timestamp": "2025-01-15 14:32:01", "rule_id": "NIDS-004", "name": "Possible SQLi in HTTP", "severity": "CRITICAL", "src": "192.168.1.100:54321", "dst": "192.168.1.1:80", "proto": "TCP"}
```

## 📁 Project Structure
```
CodeAlpha_NetworkIDS/
├── nids.py              # Main NIDS engine
└── README.md
```

## 🔧 Extending the NIDS
To add custom rules, add a tuple to the `RULES` list in `nids.py`:
```python
("NIDS-015", "Custom Rule Name", "HIGH",
 "Description of what this detects.",
 lambda p: TCP in p and p[TCP].dport == 1337)
```

## ⚠️ Legal Notice
> Deploy only on networks you own or have **explicit written permission** to monitor.  
> Unauthorized network monitoring may violate laws including CFAA and local equivalents.
