#!/usr/bin/env python3
"""Wi-Fi Inbound Packet & Process Monitor.

Monitors inbound network packets arriving over the active physical Wi-Fi
interface, maps destination ports to local running processes, flags
suspicious or high-rate inbound activity, displays a live Rich terminal
dashboard, and exports a JSON session summary upon exit.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import platform
import socket
import sys
import threading
import time
from collections import Counter, defaultdict, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple

import psutil
from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

try:
    from scapy.all import DNS, ICMP, IP, TCP, UDP, conf, sniff  # type: ignore
    from scapy.error import Scapy_Exception  # type: ignore
except ImportError as exc:  # pragma: no cover - handled at runtime if scapy missing
    print(f"[ERROR] Failed to import scapy: {exc}", file=sys.stderr)
    print("Install dependencies with: pip install -r requirements.txt", file=sys.stderr)
    sys.exit(1)


# Sensitive inbound destination ports commonly targeted by scans or brute-force
SENSITIVE_PORTS: Dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    445: "SMB",
    3389: "RDP",
}

# Rate-limiting anomaly threshold: > 50 packets from a single IP within 5 seconds
RATE_LIMIT_MAX_PACKETS = 50
RATE_LIMIT_WINDOW_SECONDS = 5.0

# Port-to-process cache TTL in seconds
PROCESS_CACHE_TTL_SECONDS = 2.5

# Maximum recent packets displayed in the live dashboard
MAX_DISPLAY_ROWS = 20

# Keywords identifying virtual, loopback, or VPN adapters to ignore during auto-detection
VIRTUAL_ADAPTER_KEYWORDS: Tuple[str, ...] = (
    "virtualbox",
    "vbox",
    "vmware",
    "vmnet",
    "vethernet",
    "hyper-v",
    "wsl",
    "docker",
    "br-",
    "veth",
    "virbr",
    "loopback",
    "tun",
    "tap",
    "wg",
    "wireguard",
    "openvpn",
    "tailscale",
    "zerotier",
    "hamachi",
    "nordlynx",
    "proton",
    "cisco",
    "anyconnect",
    "fortinet",
    "npcap",
    "bluetooth",
    "teredo",
    "isatap",
)

# Keywords indicating a physical Wi-Fi interface across Windows, Linux, and macOS
WIFI_INTERFACE_KEYWORDS: Tuple[str, ...] = (
    "wi-fi",
    "wifi",
    "wlan",
    "wlp",
    "wlx",
    "wireless",
    "airport",
)


@dataclass
class PacketRecord:
    """Normalized representation of a single captured inbound packet."""

    timestamp: str
    src_ip: str
    protocol: str
    dst_port: Optional[int]
    size_bytes: int
    process_name: str
    pid: Optional[int]
    alert_level: str = "NORMAL"  # NORMAL, WARNING, CRITICAL
    alert_reason: str = ""


@dataclass
class SecurityAlert:
    """Recorded security anomaly for reporting and JSON export."""

    timestamp: str
    src_ip: str
    dst_port: Optional[int]
    protocol: str
    severity: str
    reason: str
    process_name: str


@dataclass
class MonitorState:
    """Thread-safe shared state for packet stats, recent rows, and alerts."""

    interface: str
    local_ip: str
    start_time: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    total_packets: int = 0
    total_bytes: int = 0
    protocol_counts: Counter[str] = field(default_factory=Counter)
    src_ip_counts: Counter[str] = field(default_factory=Counter)
    src_ip_bytes: Counter[str] = field(default_factory=Counter)
    app_counts: Counter[str] = field(default_factory=Counter)
    app_bytes: Counter[str] = field(default_factory=Counter)
    recent_packets: Deque[PacketRecord] = field(
        default_factory=lambda: deque(maxlen=MAX_DISPLAY_ROWS)
    )
    alerts: List[SecurityAlert] = field(default_factory=list)
    ip_timestamps: Dict[str, Deque[float]] = field(
        default_factory=lambda: defaultdict(deque)
    )
    active_rate_alerts: Dict[str, float] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)


class ProcessMapper:
    """Maps local (protocol, port) pairs to (process_name, pid) with TTL caching."""

    def __init__(self, ttl_seconds: float = PROCESS_CACHE_TTL_SECONDS) -> None:
        self._ttl = ttl_seconds
        self._last_refresh = 0.0
        self._cache: Dict[Tuple[str, int], Tuple[str, Optional[int]]] = {}
        self._lock = threading.Lock()

    def _refresh_cache(self) -> None:
        """Rebuild the local port-to-process table from psutil."""
        mapping: Dict[Tuple[str, int], Tuple[str, Optional[int]]] = {}
        try:
            connections = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError, OSError):
            connections = []

        pid_name_cache: Dict[int, str] = {}
        for conn in connections:
            if not conn.laddr:
                continue
            port = conn.laddr.port
            proto = "TCP" if conn.type == socket.SOCK_STREAM else "UDP"
            pid = conn.pid
            if pid is None:
                mapping.setdefault((proto, port), ("System", None))
                continue

            if pid not in pid_name_cache:
                try:
                    pid_name_cache[pid] = psutil.Process(pid).name()
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    pid_name_cache[pid] = "Unknown/System"

            mapping[(proto, port)] = (pid_name_cache[pid], pid)

        self._cache = mapping
        self._last_refresh = time.monotonic()

    def lookup(self, protocol: str, dst_port: Optional[int]) -> Tuple[str, Optional[int]]:
        """Return (process_name, pid) for a local destination port and protocol."""
        if dst_port is None:
            return ("System/Kernel", None)

        lookup_proto = "UDP" if protocol in ("UDP", "DNS") else "TCP"
        with self._lock:
            now = time.monotonic()
            if now - self._last_refresh >= self._ttl:
                self._refresh_cache()

            result = self._cache.get((lookup_proto, dst_port))
            if result is not None:
                return result

            # Fallback for DNS over TCP
            if protocol == "DNS":
                alt = self._cache.get(("TCP", dst_port))
                if alt is not None:
                    return alt

        return ("Unknown/System", None)


def _get_default_route_ip() -> Optional[str]:
    """Determine the local IPv4 address used for default outbound/Wi-Fi traffic."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        ip_addr = sock.getsockname()[0]
        return ip_addr
    except OSError:
        return None
    finally:
        sock.close()


def _is_virtual_interface(name: str) -> bool:
    """Return True if an interface name matches known virtual or VPN adapters."""
    lowered = name.lower()
    if lowered == "lo" or lowered.startswith("lo"):
        return True
    return any(keyword in lowered for keyword in VIRTUAL_ADAPTER_KEYWORDS)


def _is_wifi_interface(name: str) -> bool:
    """Return True if an interface name suggests a physical Wi-Fi adapter."""
    lowered = name.lower()
    return any(keyword in lowered for keyword in WIFI_INTERFACE_KEYWORDS)


def _is_valid_ipv4(ip_str: str) -> bool:
    """Return True if ip_str is a usable non-loopback, non-link-local IPv4 address."""
    try:
        addr = ipaddress.IPv4Address(ip_str)
        return not (addr.is_loopback or addr.is_link_local or addr.is_unspecified)
    except ipaddress.AddressValueError:
        return False


def detect_wifi_interface(override: Optional[str] = None) -> Tuple[str, str]:
    """Detect the active physical Wi-Fi interface name and its local IPv4 address.

    Args:
        override: Optional interface name provided via ``--interface``.

    Returns:
        A tuple of ``(interface_name, local_ipv4)``.

    Raises:
        RuntimeError: If no suitable active IPv4 interface can be found.
    """
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    default_ip = _get_default_route_ip()

    if override:
        if override not in addrs:
            available = ", ".join(sorted(addrs.keys()))
            raise RuntimeError(
                f"Interface '{override}' was not found. Available interfaces: {available}"
            )
        for snic in addrs[override]:
            if snic.family == socket.AF_INET and _is_valid_ipv4(snic.address):
                return (override, snic.address)
        raise RuntimeError(
            f"Interface '{override}' does not have an active IPv4 address."
        )

    candidates: List[Tuple[int, str, str]] = []
    for iface_name, snics in addrs.items():
        if _is_virtual_interface(iface_name):
            continue
        iface_stat = stats.get(iface_name)
        if iface_stat is not None and not iface_stat.isup:
            continue

        for snic in snics:
            if snic.family != socket.AF_INET:
                continue
            ip_str = snic.address
            if not _is_valid_ipv4(ip_str):
                continue

            # Score candidates: physical Wi-Fi + matching default route gets highest priority
            score = 0
            if _is_wifi_interface(iface_name):
                score += 100
            if default_ip and ip_str == default_ip:
                score += 50
            # On macOS, en0 is commonly the primary Wi-Fi interface
            if platform.system() == "Darwin" and iface_name == "en0":
                score += 25
            candidates.append((score, iface_name, ip_str))

    if candidates:
        candidates.sort(key=lambda item: item[0], reverse=True)
        _, best_iface, best_ip = candidates[0]
        return (best_iface, best_ip)

    if default_ip:
        return ("default", default_ip)

    raise RuntimeError(
        "Could not auto-detect an active physical Wi-Fi/network IPv4 interface. "
        "Ensure you are connected to Wi-Fi or pass --interface <name>."
    )


def format_bytes(num_bytes: int) -> str:
    """Format a byte count into a human-readable string."""
    size = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024.0 or unit == "GB":
            return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} B"
        size /= 1024.0
    return f"{num_bytes} B"


def _evaluate_threat(
    state: MonitorState,
    src_ip: str,
    dst_port: Optional[int],
    now_mono: float,
) -> Tuple[str, str]:
    """Evaluate inbound packet against sensitive port and packet-rate rules.

    Must be called while holding ``state.lock``.
    """
    reasons: List[str] = []
    level = "NORMAL"

    # 1. Sensitive inbound port check
    if dst_port is not None and dst_port in SENSITIVE_PORTS:
        service = SENSITIVE_PORTS[dst_port]
        reasons.append(f"Sensitive port {dst_port} ({service})")
        level = "WARNING"

    # 2. Sliding-window flood / port-scan rate check (>50 packets in 5s)
    timestamps = state.ip_timestamps[src_ip]
    timestamps.append(now_mono)
    cutoff = now_mono - RATE_LIMIT_WINDOW_SECONDS
    while timestamps and timestamps[0] < cutoff:
        timestamps.popleft()

    if len(timestamps) > RATE_LIMIT_MAX_PACKETS:
        reasons.append(
            f"High rate: {len(timestamps)} pkts/{int(RATE_LIMIT_WINDOW_SECONDS)}s"
        )
        level = "CRITICAL"
        state.active_rate_alerts[src_ip] = now_mono

    return (level, " | ".join(reasons))


def record_packet(
    state: MonitorState,
    mapper: ProcessMapper,
    timestamp_str: str,
    src_ip: str,
    protocol: str,
    dst_port: Optional[int],
    size_bytes: int,
    now_mono: Optional[float] = None,
) -> PacketRecord:
    """Map process, check anomalies, and update shared monitor state."""
    proc_name, pid = mapper.lookup(protocol, dst_port)
    app_label = f"{proc_name} ({pid})" if pid is not None else proc_name
    mono_ts = now_mono if now_mono is not None else time.monotonic()

    with state.lock:
        alert_level, alert_reason = _evaluate_threat(state, src_ip, dst_port, mono_ts)

        record = PacketRecord(
            timestamp=timestamp_str,
            src_ip=src_ip,
            protocol=protocol,
            dst_port=dst_port,
            size_bytes=size_bytes,
            process_name=proc_name,
            pid=pid,
            alert_level=alert_level,
            alert_reason=alert_reason,
        )

        state.total_packets += 1
        state.total_bytes += size_bytes
        state.protocol_counts[protocol] += 1
        state.src_ip_counts[src_ip] += 1
        state.src_ip_bytes[src_ip] += size_bytes
        state.app_counts[app_label] += 1
        state.app_bytes[app_label] += size_bytes
        state.recent_packets.append(record)

        if alert_level != "NORMAL":
            state.alerts.append(
                SecurityAlert(
                    timestamp=timestamp_str,
                    src_ip=src_ip,
                    dst_port=dst_port,
                    protocol=protocol,
                    severity=alert_level,
                    reason=alert_reason,
                    process_name=app_label,
                )
            )

    return record


def decode_scapy_packet(
    packet: Any, state: MonitorState, mapper: ProcessMapper
) -> None:
    """Extract fields from a Scapy packet and record it in state."""
    if not packet.haslayer(IP):
        return

    ip_layer = packet[IP]
    src_ip = str(ip_layer.src)
    size_bytes = len(bytes(ip_layer.payload)) if ip_layer.payload else len(bytes(packet))
    timestamp_str = datetime.now().strftime("%H:%M:%S.%f")[:-3]

    protocol = "OTHER"
    dst_port: Optional[int] = None

    if packet.haslayer(TCP):
        tcp_layer = packet[TCP]
        dst_port = int(tcp_layer.dport)
        src_port = int(tcp_layer.sport)
        protocol = "DNS" if (dst_port == 53 or src_port == 53 or packet.haslayer(DNS)) else "TCP"
    elif packet.haslayer(UDP):
        udp_layer = packet[UDP]
        dst_port = int(udp_layer.dport)
        src_port = int(udp_layer.sport)
        protocol = "DNS" if (dst_port == 53 or src_port == 53 or packet.haslayer(DNS)) else "UDP"
    elif packet.haslayer(ICMP):
        protocol = "ICMP"

    record_packet(
        state=state,
        mapper=mapper,
        timestamp_str=timestamp_str,
        src_ip=src_ip,
        protocol=protocol,
        dst_port=dst_port,
        size_bytes=size_bytes,
    )


def build_dashboard(state: MonitorState, is_demo: bool = False) -> Group:
    """Render the live Rich stats header and last-20-packets table."""
    with state.lock:
        total_packets = state.total_packets
        total_bytes = state.total_bytes
        alert_count = len(state.alerts)
        rows = list(state.recent_packets)
        interface = state.interface
        local_ip = state.local_ip

    mode_tag = " [bold magenta](DEMO MODE)[/]" if is_demo else ""
    alert_style = "bold red" if alert_count > 0 else "bold green"

    header_text = Text.from_markup(
        f"[bold cyan]Interface:[/] {interface}   "
        f"[bold cyan]Local Wi-Fi IP:[/] {local_ip}{mode_tag}\n"
        f"[bold white]Total Packets:[/] [bold green]{total_packets}[/]   "
        f"[bold white]Total Data Received:[/] [bold cyan]{format_bytes(total_bytes)}[/]   "
        f"[bold white]Active Alerts:[/] [{alert_style}]{alert_count}[/]"
    )
    header_panel = Panel(
        header_text,
        title="[bold white]Wi-Fi Inbound Packet & Process Monitor[/]",
        border_style="cyan",
        padding=(0, 1),
    )

    table = Table(
        show_header=True,
        header_style="bold bright_blue",
        expand=True,
        border_style="dim",
    )
    table.add_column("Timestamp", style="dim", width=13, no_wrap=True)
    table.add_column("Source IP", width=16, no_wrap=True)
    table.add_column("Proto", width=7, justify="center")
    table.add_column("Dst Port", width=9, justify="right")
    table.add_column("Size", width=10, justify="right")
    table.add_column("Process (PID)", min_width=18)
    table.add_column("Status / Alert", min_width=22)

    for pkt in rows:
        port_str = str(pkt.dst_port) if pkt.dst_port is not None else "-"
        proc_str = (
            f"{pkt.process_name} ({pkt.pid})"
            if pkt.pid is not None
            else pkt.process_name
        )

        if pkt.alert_level == "CRITICAL":
            row_style = "bold red"
            status_text = f"[!] {pkt.alert_reason}"
        elif pkt.alert_level == "WARNING":
            row_style = "bold yellow"
            status_text = f"[!] {pkt.alert_reason}"
        else:
            row_style = ""
            status_text = "OK"

        table.add_row(
            pkt.timestamp,
            pkt.src_ip,
            pkt.protocol,
            port_str,
            format_bytes(pkt.size_bytes),
            proc_str,
            status_text,
            style=row_style,
        )

    footer = Text(
        "Press Ctrl+C to stop capture and export session_summary.json",
        style="dim italic",
    )
    return Group(header_panel, table, footer)


def export_session_summary(
    state: MonitorState, output_path: Path = Path("session_summary.json")
) -> Path:
    """Write aggregated session statistics and alerts to a JSON file."""
    end_time = datetime.now(timezone.utc).isoformat()
    with state.lock:
        summary: Dict[str, Any] = {
            "session": {
                "interface": state.interface,
                "local_ip": state.local_ip,
                "start_time_utc": state.start_time,
                "end_time_utc": end_time,
                "total_packets": state.total_packets,
                "total_bytes_received": state.total_bytes,
                "total_data_human": format_bytes(state.total_bytes),
                "total_alerts": len(state.alerts),
            },
            "top_external_source_ips": [
                {
                    "ip": ip,
                    "packets": count,
                    "bytes": state.src_ip_bytes[ip],
                }
                for ip, count in state.src_ip_counts.most_common(10)
            ],
            "protocol_breakdown": dict(state.protocol_counts),
            "top_receiving_applications": [
                {
                    "application": app,
                    "packets": count,
                    "bytes": state.app_bytes[app],
                }
                for app, count in state.app_counts.most_common(10)
            ],
            "security_alerts": [asdict(alert) for alert in state.alerts],
        }

    output_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return output_path


def print_permission_help(console: Console, error: Exception) -> None:
    """Print friendly, OS-specific instructions for packet-capture permission/driver errors."""
    system = platform.system()
    console.print(
        Panel.fit(
            f"[bold red]Packet Capture Permission / Driver Error[/]\n\n"
            f"[white]Details:[/] {error}",
            border_style="red",
        )
    )

    if system == "Windows":
        console.print(
            "[bold yellow]How to fix on Windows 10/11:[/]\n"
            "  1. Install [bold]Npcap[/] from https://npcap.com/ "
            "(enable 'WinPcap API-compatible Mode' during installation).\n"
            "  2. Run your terminal (PowerShell or Command Prompt) "
            "[bold]As Administrator[/].\n"
            "  3. Or test the dashboard without admin rights using: "
            "[bold cyan]python wifi_monitor.py --demo[/]"
        )
    elif system == "Linux":
        console.print(
            "[bold yellow]How to fix on Linux:[/]\n"
            "  1. Run with elevated privileges:\n"
            "     [bold cyan]sudo ./venv/bin/python wifi_monitor.py[/]\n"
            "  2. Or grant raw-socket capabilities to Python:\n"
            "     [bold cyan]sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f $(which python3))[/]\n"
            "  3. Or test without root using: [bold cyan]python3 wifi_monitor.py --demo[/]"
        )
    else:
        console.print(
            "[bold yellow]How to fix on macOS:[/]\n"
            "  1. Run with [bold]sudo[/] so BPF devices (/dev/bpf*) are readable:\n"
            "     [bold cyan]sudo ./venv/bin/python wifi_monitor.py[/]\n"
            "  2. Or test without root using: [bold cyan]python3 wifi_monitor.py --demo[/]"
        )


class DemoProcessMapper(ProcessMapper):
    """Process mapper used in --demo mode with realistic local process names."""

    _DEMO_PORTS: Dict[Tuple[str, int], Tuple[str, Optional[int]]] = {
        ("TCP", 443): ("chrome.exe", 4820),
        ("UDP", 53): ("svchost.exe", 1140),
        ("TCP", 53): ("svchost.exe", 1140),
        ("UDP", 50001): ("Discord.exe", 9312),
        ("TCP", 5228): ("Slack.exe", 6404),
        ("TCP", 22): ("sshd.exe", 2048),
        ("TCP", 445): ("System", 4),
        ("TCP", 3389): ("svchost.exe", 1592),
        ("TCP", 21): ("Unknown/System", None),
        ("TCP", 23): ("Unknown/System", None),
    }

    def lookup(self, protocol: str, dst_port: Optional[int]) -> Tuple[str, Optional[int]]:
        if dst_port is None:
            return ("System/Kernel", None)
        proto_key = "UDP" if protocol in ("UDP", "DNS") else "TCP"
        return self._DEMO_PORTS.get((proto_key, dst_port), ("chrome.exe", 4820))


def run_demo_mode(console: Console, export_enabled: bool) -> int:
    """Simulate 15 realistic inbound packets including normal traffic and alerts."""
    try:
        interface, local_ip = detect_wifi_interface()
    except RuntimeError:
        interface, local_ip = ("Wi-Fi (Simulated)", "192.168.1.42")

    state = MonitorState(interface=interface, local_ip=local_ip)
    mapper = DemoProcessMapper()

    simulated_packets: List[Tuple[str, str, Optional[int], int]] = [
        ("142.250.190.78", "TCP", 443, 1420),     # Google HTTPS -> Chrome
        ("8.8.8.8", "DNS", 53, 128),              # DNS response -> svchost
        ("162.159.130.234", "UDP", 50001, 312),   # Discord voice/media
        ("151.101.1.69", "TCP", 443, 2840),       # CDN HTTPS -> Chrome
        ("34.117.59.81", "TCP", 5228, 512),       # Slack push
        ("185.220.101.45", "TCP", 22, 64),        # Alert: SSH probe
        ("104.244.42.1", "TCP", 443, 1380),       # Normal HTTPS
        ("1.1.1.1", "DNS", 53, 96),               # Cloudflare DNS
        ("185.220.101.45", "TCP", 445, 78),       # Alert: SMB probe
        ("162.159.130.234", "UDP", 50001, 420),   # Discord media
        ("198.51.100.23", "ICMP", None, 64),      # Inbound ping
        ("185.220.101.45", "TCP", 3389, 84),      # Alert: RDP probe
        ("142.250.190.78", "TCP", 443, 4096),     # Chrome stream
        ("185.220.101.45", "TCP", 21, 60),        # Alert: FTP probe
        ("185.220.101.45", "TCP", 23, 60),        # Alert: Telnet probe
    ]

    with Live(
        build_dashboard(state, is_demo=True),
        console=console,
        refresh_per_second=6,
        screen=False,
    ) as live:
        for src_ip, proto, dst_port, size_bytes in simulated_packets:
            ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
            record_packet(
                state=state,
                mapper=mapper,
                timestamp_str=ts,
                src_ip=src_ip,
                protocol=proto,
                dst_port=dst_port,
                size_bytes=size_bytes,
            )
            live.update(build_dashboard(state, is_demo=True))
            time.sleep(0.15)

    if export_enabled:
        out = export_session_summary(state)
        console.print(f"\n[bold green]Session summary exported to:[/] {out.resolve()}")
    else:
        console.print("\n[dim]JSON export skipped (--no-export).[/]")

    return 0


def run_live_capture(
    console: Console, interface_override: Optional[str], export_enabled: bool
) -> int:
    """Start live inbound packet capture on the detected physical Wi-Fi interface."""
    try:
        interface, local_ip = detect_wifi_interface(override=interface_override)
    except RuntimeError as exc:
        console.print(f"[bold red]Interface Error:[/] {exc}")
        return 1

    state = MonitorState(interface=interface, local_ip=local_ip)
    mapper = ProcessMapper()
    stop_event = threading.Event()
    capture_error: List[Exception] = []

    bpf_filter = f"ip and dst host {local_ip}"
    sniff_iface = None if interface == "default" else interface

    # Suppress noisy Scapy warnings on Windows if optional layers/routes are absent
    conf.verb = 0

    def _sniffer_worker() -> None:
        try:
            sniff(
                iface=sniff_iface,
                filter=bpf_filter,
                prn=lambda pkt: decode_scapy_packet(pkt, state, mapper),
                store=False,
                stop_filter=lambda _: stop_event.is_set(),
            )
        except Exception as exc:  # noqa: BLE001 - capture driver/permission errors
            capture_error.append(exc)
            stop_event.set()

    sniffer_thread = threading.Thread(target=_sniffer_worker, daemon=True)
    sniffer_thread.start()

    try:
        with Live(
            build_dashboard(state),
            console=console,
            refresh_per_second=4,
            screen=False,
        ) as live:
            while not stop_event.is_set():
                live.update(build_dashboard(state))
                time.sleep(0.25)
    except KeyboardInterrupt:
        stop_event.set()
    finally:
        stop_event.set()
        sniffer_thread.join(timeout=2.0)

    if capture_error:
        err = capture_error[0]
        if isinstance(err, (PermissionError, OSError, Scapy_Exception, RuntimeError)):
            print_permission_help(console, err)
        else:
            console.print(f"[bold red]Unexpected capture error:[/] {err}")
        return 1

    if export_enabled:
        out = export_session_summary(state)
        console.print(f"\n[bold green]Session summary exported to:[/] {out.resolve()}")
    else:
        console.print("\n[dim]JSON export skipped (--no-export).[/]")

    return 0


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        prog="wifi_monitor.py",
        description="Wi-Fi Inbound Packet & Process Monitor — inspect inbound packets and map them to local processes.",
    )
    parser.add_argument(
        "--interface",
        type=str,
        default=None,
        help="Optional network interface name override (auto-detects physical Wi-Fi by default).",
    )
    parser.add_argument(
        "--export",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Export session_summary.json on exit (default: True; use --no-export to disable).",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Simulate 15 realistic incoming packets and alerts without requiring admin privileges.",
    )
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    """Application entry point."""
    args = parse_args(argv)
    console = Console()

    if args.demo:
        return run_demo_mode(console=console, export_enabled=args.export)

    return run_live_capture(
        console=console,
        interface_override=args.interface,
        export_enabled=args.export,
    )


if __name__ == "__main__":
    sys.exit(main())
