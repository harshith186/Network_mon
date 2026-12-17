# 🌐 NetMonitor — Multi-NIC Real-Time Network Traffic Observatory

A real-time, multi-interface network traffic monitoring and packet analysis platform built with **Python, Flask, Pandas, and Scapy**. NetMonitor captures live packets across **all active Network Interface Cards (NICs)** or a single selected adapter (Wi-Fi, Ethernet, Loopback, Virtual adapters) and displays full-spectrum **IPv4, IPv6, and Layer 2** telemetry in a modern web dashboard.

---

## ✅ Features

- **🌐 Multi-NIC Packet Capture** — Capture simultaneously from **All Network Interfaces** or target a specific NIC via Scapy's `AsyncSniffer` in promiscuous mode.
- **📡 Full-Protocol Visibility** — Captures **IPv4**, **IPv6**, and **Layer 2** traffic including **TCP**, **UDP**, **QUIC**, **DNS** (with queried domain extraction), **ICMP**, **ICMPv6**, **ARP**, **IGMP**, and raw Ethernet frames.
- **📊 Live Telemetry & Analytics** — Real-time throughput chart (`pkt/s`), protocol distribution bar, IPv4/IPv6 mix, average packet size, total byte volume, Top Services, and Top Talkers.
- **🔍 Advanced Filtering & Search** — Filter by Protocol, IP Version (`IPv4` / `IPv6` / `L2`), Captured NIC, Source IP/MAC, Destination IP/MAC, or quick-search across ports, services, and packet info.
- **🔎 Packet Inspector Modal** — Click any packet row to inspect full packet metadata and apply one-click source/destination IP filters.
- **🗺️ Bi-Directional Port & Protocol Mapping** — Identifies services on both source and destination ports (HTTP, HTTPS, QUIC, DNS, mDNS, SSH, DHCP, SMB, RDP, PostgreSQL, Redis, etc.).
- **💾 Session Persistence & CSV Export** — Automatically saves captured packets to `traffic_data.csv`, supports reloading previous sessions, and provides one-click **Export CSV** (`/export`).
- **⚡ Configurable Auto-Refresh & Freeze Mode** — Switch polling intervals (`1s` / `1.5s` / `3s`) or freeze table updates while background capture continues.
- **📋 Terminal System Logs** — Live timestamped console tracking capture state, active interfaces, filter results, and warnings.

---

## 🛠️ Tech Stack

| Layer | Technology |
|-------|------------|
| Backend | Python 3.11+, Flask |
| Packet Capture | Scapy (`AsyncSniffer`), Npcap (Windows) |
| Data Handling | Pandas |
| Frontend | HTML5, CSS3, Vanilla JavaScript, HTML5 Canvas |

---

## 📦 Installation

### Step 1: Install Npcap (Windows)
Required by Scapy for live NIC packet capture on Windows.  
👉 Download: https://npcap.com/#download

### Step 2: Install Python Dependencies
```bash
pip install flask pandas scapy
```

---

## ▶️ How to Run

> ⚠️ **Note:** On Windows, run your terminal as **Administrator** if your Npcap configuration restricts non-admin packet capture.

```bash
python app.py
```

Then open your browser at:
```text
http://127.0.0.1:5000
```

---

## 📁 Project Structure

## 📁 Project Structure

```text
NetMonitor/
├── app.py                   # Flask backend + multi-NIC Scapy packet capture engine
├── README.md                # Project documentation
├── .gitignore               # Git ignore rules
└── engine/
    ├── traffic_data.csv     # Auto-generated session dataset (created at runtime)
    ├── templates/
    │   └── index.html       # Dashboard HTML & client-side telemetry logic
    └── static/
        └── style.css        # Dashboard glassmorphic styles
```

---

## 📊 Dataset Description

NetMonitor builds a live dataset (`traffic_data.csv`) dynamically during each monitoring session using thread-safe buffered writes. Each captured packet record contains 11 fields:

| Field | Description | Example |
|-------|-------------|---------|
| `Time` | Capture timestamp | `12:07:16` |
| `Interface` | NIC that captured the packet | `Wi-Fi` |
| `IP_Version` | Network / link layer type | `IPv4` / `IPv6` / `L2` |
| `Source_IP` | Sender IP or MAC address | `2409:40f2:2d:fae2:...` |
| `Destination_IP` | Receiver IP or MAC address | `2001:4860:4846:400::` |
| `Protocol` | Transport or network protocol | `TCP` / `UDP` / `ICMP` / `ICMPv6` / `ARP` / `OTHER` |
| `Packet_Size` | Total packet length in bytes | `74` |
| `Source_Port` | Sender port (`0` for non-port protocols) | `54037` |
| `Destination_Port` | Receiver port (`0` for non-port protocols) | `443` |
| `Service` | Mapped application/protocol service | `HTTPS` / `QUIC` / `DNS` |
| `Info` | Human-readable packet summary | `DNS Query: example.com` |

---

## 🚀 How It Works

1. Open the dashboard — `/interfaces` automatically populates the **NIC** dropdown with all detected network adapters.
2. Select **All Network Interfaces (All NICs)** (default) or a specific NIC and click **Start Capture** (`POST /start`).
3. Scapy's `AsyncSniffer` captures all IPv4, IPv6, and Layer 2 packets in the background and streams them into memory and `traffic_data.csv`.
4. The dashboard polls `/data` to update KPI cards, the live Canvas throughput chart, Top Services/Talkers, and the packet stream table.
5. Click any packet row to open the **Packet Inspector**, or use the filter bar to narrow down traffic.
6. Click **Stop** (`POST /stop`) to halt capture cleanly, **Export CSV** (`/export`) to download the dataset, or **Load Previous** to reload the saved `traffic_data.csv` session.

---

## 🔌 Port & Service Mapping

NetMonitor inspects both source and destination ports as well as packet layers to identify services:

| Port / Layer | Service |
|--------------|---------|
| `20` / `21` | FTP-DATA / FTP |
| `22` | SSH |
| `23` | Telnet |
| `25` / `465` / `587` | SMTP / SMTPS |
| `53` / DNS Layer | DNS |
| `67` / `68` / `546` / `547` | DHCP / DHCPv6 |
| `80` / `8000` / `8080` | HTTP / HTTP-ALT |
| `110` / `995` | POP3 / POP3S |
| `123` | NTP |
| `143` / `993` | IMAP / IMAPS |
| `161` / `162` | SNMP |
| `443` (TCP) / `8443` | HTTPS / HTTPS-ALT |
| `443` (UDP) | QUIC |
| `445` / `137–139` | SMB / NetBIOS |
| `1883` | MQTT |
| `1900` | SSDP |
| `3306` / `5432` / `6379` / `27017` | MySQL / PostgreSQL / Redis / MongoDB |
| `3389` | RDP |
| `5353` / `5355` | mDNS / LLMNR |

Unknown ports are displayed as `Port-XXXX`.
