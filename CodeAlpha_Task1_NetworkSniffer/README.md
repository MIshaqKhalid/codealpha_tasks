# 🌐 CodeAlpha Task 1 — Basic Network Sniffer

> **CodeAlpha Cybersecurity Internship**  
> Developer: Ishaq | GitHub Repo: `CodeAlpha_NetworkSniffer`

---

## 📌 Overview
A Python-based network packet sniffer that captures live traffic, parses protocol layers (Ethernet → IP → TCP/UDP/ICMP), and displays useful information including source/destination IPs, ports, flags, DNS queries, and hex payloads.

## ✨ Features
- ✅ Captures live packets using **Scapy** (preferred) or raw sockets (fallback)
- ✅ Decodes **IPv4, TCP, UDP, ICMP, DNS** layers
- ✅ Detects common services: HTTP, HTTPS, SSH, FTP, MySQL, SMTP
- ✅ **BPF filter** support (e.g., `tcp port 80`)
- ✅ Hex dump of packet payloads
- ✅ Live capture stats on exit (protocol breakdown with bar chart)
- ✅ Colourised terminal output for easy reading

## 🛠 Requirements
```bash
pip install scapy
```

## 🚀 Usage
```bash
# Capture all traffic (unlimited)
sudo python3 network_sniffer.py

# Capture on specific interface
sudo python3 network_sniffer.py -i eth0

# Capture 100 packets and filter HTTP only
sudo python3 network_sniffer.py -c 100 -f "tcp port 80"

# Capture DNS traffic
sudo python3 network_sniffer.py -f "udp port 53"

# List available interfaces
sudo python3 network_sniffer.py --list
```

## 📋 Sample Output
```
[#1]  14:32:01.123
  [IP]  192.168.1.5 → 8.8.8.8  proto=UDP  ttl=64  len=60
  [UDP] :52341 → :53  len=40
  [DNS Query]   → www.google.com.

[#2]  14:32:01.145
  [IP]  192.168.1.5 → 142.250.80.46  proto=TCP  ttl=64  len=52
  [TCP] :54210 → :443  flags=SYN  seq=123456789
  [HTTPS/TLS]
```

## ⚠️ Legal Notice
> This tool is for **educational and authorized testing purposes only**.  
> Do NOT use on networks you do not own or have explicit permission to monitor.  
> Unauthorized packet sniffing may violate laws including the Computer Fraud and Abuse Act (CFAA).

## 📁 Project Structure
```
CodeAlpha_NetworkSniffer/
├── network_sniffer.py   # Main script
└── README.md
```
