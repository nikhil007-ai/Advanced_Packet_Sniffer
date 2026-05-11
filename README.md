# Advanced Packet Sniffer + ARP Spoofing Detector

A professional real-time packet sniffer and ARP spoofing detection system built using Python, Scapy, and CustomTkinter.

This project captures live network packets, analyzes protocols, detects ARP spoofing attacks, performs network scanning, exports PCAP files, and provides a modern GUI dashboard for real-time monitoring.


---

# Features

## Core Features

- Real-time packet sniffing
- ARP spoofing detection
- Live protocol analysis
- GUI dashboard
- Multi-threaded monitoring
- Device discovery scanner

---

## Advanced Features

- Protocol filtering
- Save PCAP files
- Export logs
- Search packets
- Packet statistics
- Payload preview
- Real-time monitoring
- Dark mode interface

---

# Supported Protocols

- TCP
- UDP
- DNS
- ARP
- ICMP
- Ethernet
- IP

---

# Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core Programming |
| Scapy | Packet Sniffing & Analysis |
| CustomTkinter | Modern GUI |
| Threading | Multi-threading |
| Colorama | Terminal Styling |

---

# Project Structure

```text
Advanced_Packet_Sniffer/
│
├── main.py
├── packet_sniffer.py
├── arp_detector.py
├── network_scanner.py
├── logger.py
├── requirements.txt
├── README.md
├── alerts.txt
├── screenshots/
├── captures/
│
└── gui/
    └── dashboard.py
```

---

# Quick Start

## Linux / Kali Linux

### Clone Repository

```bash
git clone https://github.com/nikhil007-ai/Advanced_Packet_Sniffer.git
```

```bash
cd Advanced_Packet_Sniffer
```

---

### Install Dependencies

```bash
pip install -r requirements.txt --break-system-packages
```

---

### Install Tkinter

```bash
sudo apt update
sudo apt install python3-tk -y
```

---

### Run Project

```bash
sudo python3 main.py
```

---

# Windows Setup

## Clone Repository

```bash
git clone https://github.com/nikhil007-ai/Advanced_Packet_Sniffer.git
```

```bash
cd Advanced_Packet_Sniffer
```

---

## Install Required Packages

```bash
pip install -r requirements.txt
```

## Run Project

Run terminal as Administrator:

```bash
python main.py
```
---

# GUI Dashboard Features

The GUI includes:

- Interface selection
- Packet counters
- ARP alert counters
- Real-time packet logs
- Search functionality
- Protocol filtering
- Device scanner
- Save PCAP button
- Export logs button

---

# Packet Sniffing Workflow

```text
Start Program
      ↓
Select Interface
      ↓
Capture Packets
      ↓
Analyze Protocols
      ↓
Display Packet Information
      ↓
Store Packets
      ↓
Export PCAP / Logs
```

---

# ARP Spoofing Detection Workflow

```text
Capture ARP Packet
      ↓
Extract IP + MAC
      ↓
Compare Previous Mapping
      ↓
Mismatch Found?
   ↙          ↘
 Yes           No
 ↓              ↓
Generate       Continue
Alert          Monitoring
```

---

# Save PCAP Files

Captured packets are saved as:

```text
captures/network_capture.pcap
```

Open with:
- Wireshark
- tcpdump
- NetworkMiner

---

# Export Logs

Logs are exported to:

```text
captures/exported_logs.txt
```

---

# Device Discovery

The integrated network scanner identifies:
- Active devices
- IP addresses
- MAC addresses

inside the local network.

---

# Common Errors & Fixes

## ModuleNotFoundError: customtkinter

Install:

```bash
pip install customtkinter --break-system-packages
```

---

## No module named scapy

Install:

```bash
pip install scapy --break-system-packages
```

---

## PermissionError / No Packets Captured

Run with sudo:

```bash
sudo python3 main.py
```

---

## Tkinter Missing

Install:

```bash
sudo apt install python3-tk -y
```

---

## Interface Not Found

Check interfaces:

```bash
ip a
```

OR:

```bash
ifconfig
```

---

# Learning Objectives

This project helps learn:

- Networking Fundamentals
- TCP/IP Model
- OSI Model
- Packet Sniffing
- ARP Protocol
- Intrusion Detection
- Python Automation
- GUI Development
- Cybersecurity Monitoring


---

# Safe Usage Notice

This project is intended ONLY for:

- Educational purposes
- Authorized testing
- Cybersecurity learning

Do NOT use on unauthorized networks.

---

# Recommended Tools

- Wireshark
- Kali Linux
- VirtualBox
- VMware
- Nmap

---

# Author

Nikhil Verma

Cybersecurity Enthusiast | Python Developer | Network Security Learner

---

