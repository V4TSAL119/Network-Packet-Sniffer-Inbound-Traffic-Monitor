# Wi-Fi Inbound Packet & Process Monitor

A lightweight, cross-platform Python cybersecurity tool that captures **inbound network packets** arriving over your active physical Wi-Fi adapter, maps each packet's destination port to the exact local application (`Process Name` + `PID`), flags suspicious or high-rate inbound activity in real time, and exports a structured JSON session report on exit.

---

## Features

- **Smart Physical Wi-Fi Auto-Detection:** Automatically identifies the active physical Wi-Fi interface and local IPv4 address while ignoring virtual adapters (VirtualBox, VMware, Hyper-V, WSL, Docker) and VPN tunnels (WireGuard, OpenVPN, Tailscale, etc.).
- **Strict Inbound Filtering:** Uses Scapy BPF filtering (`ip and dst host <LOCAL_IP>`) with `store=False` to monitor incoming traffic without dropping Wi-Fi connectivity or leaking memory.
- **Process Attribution with TTL Caching:** Maps `(protocol, dst_port)` to local running processes via `psutil.net_connections()` and `psutil.Process()`, using a short-lived cache so high-throughput packet capture remains responsive.
- **Real-Time Threat & Anomaly Flagging:**
  - **Sensitive Port Detection (Yellow):** Flags inbound packets targeting sensitive ports (`21` FTP, `22` SSH, `23` Telnet, `445` SMB, `3389` RDP).
  - **Flood / Port-Scan Rate Detection (Red):** Flags any external source IP sending more than **50 packets within 5 seconds** using a per-IP sliding time window.
- **Live Terminal Dashboard:** Built with `rich.live.Live` to render a live stats header (`Total Packets`, `Total Data Received`, `Active Alerts`) and the last 20 inbound packets.
- **Graceful Exit & JSON Report:** Pressing `Ctrl+C` cleanly stops the sniffer and exports `session_summary.json` with top external source IPs, protocol breakdown, top receiving applications, and all triggered security alerts.
- **Built-in Demo Mode (`--demo`):** Simulates 15 realistic inbound packets (normal browser/app traffic + port-scan probes) so you can test the dashboard and JSON export without admin privileges.

---

## Architecture Overview

```text
+-------------------------------------------------------------------+
|                        wifi_monitor.py                            |
+-------------------------------------------------------------------+
| 1. Interface Detector  | psutil.net_if_addrs() + default route IP |
|    (detect_wifi_       | Filters out VMs/VPNs, scores physical    |
|     interface)         | Wi-Fi adapters                           |
+------------------------+------------------------------------------+
| 2. Packet Capture      | scapy.sniff(filter="ip and dst host IP", |
|    (run_live_capture)  |             store=False) on worker thread|
+------------------------+------------------------------------------+
| 3. Process Mapper      | TTL-cached psutil.net_connections()      |
|    (ProcessMapper)     | Maps (TCP/UDP, dst_port) -> Process(PID) |
+------------------------+------------------------------------------+
| 4. Threat Engine       | Sensitive port check + 5s sliding-window |
|    (_evaluate_threat)  | rate limiter (>50 pkts/5s -> CRITICAL)   |
+------------------------+------------------------------------------+
| 5. Rich Dashboard &    | Live table (last 20 pkts) + Ctrl+C       |
|    JSON Exporter       | exports session_summary.json             |
+-------------------------------------------------------------------+
```

---

## Setup & Installation

### 1. Clone & Create a Virtual Environment

```bash
git clone <your-repo-url>
cd "Network Packet Sniffer & Inbound Traffic Monitor"
python -m venv venv
```

Activate the virtual environment:

- **Windows (PowerShell):**
  ```powershell
  .\venv\Scripts\Activate.ps1
  ```
- **Linux / macOS:**
  ```bash
  source venv/bin/activate
  ```

Install dependencies:

```bash
pip install -r requirements.txt
```

### 2. Platform-Specific Capture Prerequisites

Packet sniffing requires raw-socket / link-layer access:

- **Windows 10 / 11:**
  1. Install **[Npcap](https://npcap.com/)** (check *"Install Npcap in WinPcap API-compatible Mode"* during setup).
  2. Run PowerShell or Command Prompt **As Administrator** when capturing live traffic.
- **Linux:**
  Run with `sudo` or grant capabilities to Python:
  ```bash
  sudo ./venv/bin/python wifi_monitor.py
  ```
- **macOS:**
  Run with `sudo` so BPF devices (`/dev/bpf*`) are accessible:
  ```bash
  sudo ./venv/bin/python wifi_monitor.py
  ```

---

## Usage

### Run Demo Mode (No Admin Required)

```bash
python wifi_monitor.py --demo
```

### Run Live Inbound Monitoring

```bash
python wifi_monitor.py
```

### CLI Options

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--interface <NAME>` | Auto-detect | Override the network interface (e.g., `"Wi-Fi"`, `wlan0`, `en0`). |
| `--export` / `--no-export` | `True` | Export `session_summary.json` on exit (`--no-export` disables it). |
| `--demo` | `False` | Simulate 15 realistic inbound packets and alerts without admin rights. |

---

## Sample Output

See [`sample_output.log`](sample_output.log) for an example terminal session.

---

## Legal & Ethical Disclaimer

This tool is intended strictly for **educational purposes, personal network diagnostics, and authorized defensive security monitoring** on devices and networks you own or have explicit permission to inspect. Unauthorized packet interception or network monitoring may violate local, state, or federal laws. The authors assume no liability for misuse.
