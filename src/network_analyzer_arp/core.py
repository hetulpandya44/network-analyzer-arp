from __future__ import annotations

from collections import defaultdict
from datetime import datetime
import ipaddress
import json
import logging
import os
from pathlib import Path
import threading
import time
from typing import Any


BASE_DIR = Path(__file__).resolve().parents[2]
LOG_DIR = BASE_DIR / "logs"
OUTPUT_DIR = BASE_DIR / "output"
RUNTIME_OUTPUT_DIR = OUTPUT_DIR / "runtime"
UPLOAD_DIR = OUTPUT_DIR / "uploads"

for directory in (LOG_DIR, OUTPUT_DIR, RUNTIME_OUTPUT_DIR, UPLOAD_DIR):
    directory.mkdir(parents=True, exist_ok=True)


LOGGER = logging.getLogger("network_analyzer_arp")
if not LOGGER.handlers:
    LOGGER.setLevel(logging.INFO)
    LOGGER.propagate = False
    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)s | %(message)s",
        "%Y-%m-%d %H:%M:%S",
    )

    file_handler = logging.FileHandler(LOG_DIR / "network-analyzer.log", encoding="utf-8")
    file_handler.setFormatter(formatter)
    LOGGER.addHandler(file_handler)


os.environ["SCAPY_USE_PCAPDNET"] = "no"
SCAPY_AVAILABLE = False
SCAPY_IMPORT_ERROR = ""

try:
    from scapy.layers.dns import DNS
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.l2 import ARP, Ether
    from scapy.sendrecv import sniff, srp
    from scapy.utils import rdpcap

    SCAPY_AVAILABLE = True
except Exception as exc:  # pragma: no cover - depends on local environment
    SCAPY_IMPORT_ERROR = str(exc)


PORT_SCAN_THRESHOLD = 15
PORT_SCAN_WINDOW = 5
ICMP_FLOOD_THRESHOLD = 50
ICMP_FLOOD_WINDOW = 5
DNS_LONG_THRESHOLD = 50

LOCK = threading.RLock()
ARP_TABLE: dict[str, str] = {}
THREATS: list[dict[str, Any]] = []
PACKET_LOG: list[dict[str, Any]] = []
STATS: defaultdict[str, int] = defaultdict(int)
CAPTURE_ACTIVE = False
CAPTURE_THREAD: threading.Thread | None = None
PORT_SCAN_TRACKER = defaultdict(lambda: {"ports": set(), "first_seen": 0.0})
ICMP_FLOOD_TRACKER = defaultdict(lambda: {"count": 0, "first_seen": 0.0})
LAST_CAPTURE_MESSAGE = "Capture is idle."

DEMO_HOSTS = [
    {"ip": "192.168.1.1", "mac": "aa:bb:cc:dd:ee:01", "host": "gateway"},
    {"ip": "192.168.1.2", "mac": "aa:bb:cc:dd:ee:05", "host": "lab-switch"},
    {"ip": "192.168.1.5", "mac": "aa:bb:cc:dd:ee:06", "host": "student-laptop"},
    {"ip": "192.168.1.10", "mac": "aa:bb:cc:dd:ee:02", "host": "workstation"},
    {"ip": "192.168.1.20", "mac": "aa:bb:cc:dd:ee:03", "host": "printer"},
    {"ip": "192.168.1.100", "mac": "aa:bb:cc:dd:ee:04", "host": "test-server"},
    {"ip": "10.0.0.1", "mac": "ff:ee:dd:cc:bb:01", "host": "vpn-gateway"},
]


def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def threat_id(prefix: str, key: str) -> str:
    clean_key = key.replace(".", "").replace(":", "").replace("/", "")
    return f"{prefix}-{clean_key}-{int(time.time())}"


def normalize_mac(value: str | None) -> str:
    return (value or "").strip().lower()


def reset_state() -> None:
    global ARP_TABLE, THREATS, PACKET_LOG, STATS
    global PORT_SCAN_TRACKER, ICMP_FLOOD_TRACKER

    with LOCK:
        ARP_TABLE = {}
        THREATS = []
        PACKET_LOG = []
        STATS = defaultdict(int)
        PORT_SCAN_TRACKER = defaultdict(lambda: {"ports": set(), "first_seen": 0.0})
        ICMP_FLOOD_TRACKER = defaultdict(lambda: {"count": 0, "first_seen": 0.0})


def _packet_length(packet: Any) -> int:
    try:
        return len(bytes(packet))
    except Exception:
        try:
            return len(packet)
        except Exception:
            return 0


def add_packet(packet: dict[str, Any]) -> None:
    packet.setdefault("time", now_str())
    with LOCK:
        PACKET_LOG.append(packet)
        if len(PACKET_LOG) > 1000:
            PACKET_LOG.pop(0)


def add_threat(threat: dict[str, Any]) -> None:
    with LOCK:
        for existing in THREATS:
            same_type = existing["type"] == threat["type"]
            same_source = existing.get("source") == threat.get("source")
            same_target = existing.get("target_ip") == threat.get("target_ip")
            recent = (time.time() - existing.get("_ts", 0)) < 30
            if same_type and same_source and same_target and recent:
                return

        threat["_ts"] = time.time()
        threat["status"] = threat.get("status", "OPEN")
        threat["detected_at"] = threat.get("detected_at", now_str())
        THREATS.append(threat)


def _remember_arp_entry(source_ip: str, source_mac: str) -> None:
    normalized_mac = normalize_mac(source_mac)
    with LOCK:
        baseline_mac = ARP_TABLE.get(source_ip)
        if baseline_mac is None:
            ARP_TABLE[source_ip] = normalized_mac
            return

    if baseline_mac != normalized_mac:
        add_threat(
            {
                "id": threat_id("ARP", source_ip),
                "type": "ARP Cache Poisoning",
                "severity": "CRITICAL",
                "source": normalized_mac,
                "target_ip": source_ip,
                "old_mac": baseline_mac,
                "new_mac": normalized_mac,
                "mitre_id": "T1557.002",
                "mitre_name": "ARP Cache Poisoning / MITM",
                "detail": f"IP {source_ip} changed from {baseline_mac} to {normalized_mac}",
            }
        )


def _parse_arp(packet: Any) -> None:
    arp_layer = packet[ARP]
    op_code = int(getattr(arp_layer, "op", 0))
    op_name = {1: "request", 2: "reply"}.get(op_code, f"op-{op_code}")
    source_ip = getattr(arp_layer, "psrc", "")
    source_mac = normalize_mac(getattr(arp_layer, "hwsrc", ""))
    destination_ip = getattr(arp_layer, "pdst", "")

    add_packet(
        {
            "protocol": "ARP",
            "src_ip": source_ip,
            "src_mac": source_mac,
            "dst_ip": destination_ip,
            "op": op_name,
            "length": _packet_length(packet),
            "info": f"ARP {op_name}: {source_ip} is-at {source_mac}",
        }
    )
    STATS["ARP"] += 1

    if op_code == 2 and source_ip:
        _remember_arp_entry(source_ip, source_mac)


def _parse_tcp(packet: Any) -> None:
    if not packet.haslayer(IP) or not packet.haslayer(TCP):
        return

    ip_layer = packet[IP]
    tcp_layer = packet[TCP]

    flags = []
    if tcp_layer.flags & 0x02:
        flags.append("SYN")
    if tcp_layer.flags & 0x01:
        flags.append("FIN")
    if tcp_layer.flags & 0x04:
        flags.append("RST")
    if tcp_layer.flags & 0x10:
        flags.append("ACK")
    if tcp_layer.flags & 0x08:
        flags.append("PSH")

    protocol = (
        "HTTP"
        if tcp_layer.dport in (80, 8000, 8080) or tcp_layer.sport in (80, 8000, 8080)
        else "TCP"
    )
    flag_text = " ".join(flags) if flags else "NONE"
    add_packet(
        {
            "protocol": protocol,
            "src_ip": ip_layer.src,
            "dst_ip": ip_layer.dst,
            "src_port": int(tcp_layer.sport),
            "dst_port": int(tcp_layer.dport),
            "flags": flag_text,
            "length": _packet_length(packet),
            "info": (
                f"{protocol} {ip_layer.src}:{tcp_layer.sport} -> "
                f"{ip_layer.dst}:{tcp_layer.dport} [{flag_text}]"
            ),
        }
    )
    STATS[protocol] += 1

    if (tcp_layer.flags & 0x02) and not (tcp_layer.flags & 0x10):
        source_ip = ip_layer.src
        now = time.time()
        tracker = PORT_SCAN_TRACKER[source_ip]
        if now - tracker["first_seen"] > PORT_SCAN_WINDOW:
            tracker["ports"] = set()
            tracker["first_seen"] = now
        elif tracker["first_seen"] == 0:
            tracker["first_seen"] = now
        tracker["ports"].add(int(tcp_layer.dport))
        if len(tracker["ports"]) >= PORT_SCAN_THRESHOLD:
            add_threat(
                {
                    "id": threat_id("SCAN", source_ip),
                    "type": "Port Scan Detected",
                    "severity": "HIGH",
                    "source": source_ip,
                    "target": ip_layer.dst,
                    "ports_hit": len(tracker["ports"]),
                    "mitre_id": "T1046",
                    "mitre_name": "Network Service Discovery",
                    "detail": f"{source_ip} touched {len(tracker['ports'])} ports in {PORT_SCAN_WINDOW}s",
                }
            )
            tracker["ports"] = set()
            tracker["first_seen"] = now


def _parse_udp(packet: Any) -> None:
    if not packet.haslayer(IP) or not packet.haslayer(UDP):
        return

    ip_layer = packet[IP]
    udp_layer = packet[UDP]
    add_packet(
        {
            "protocol": "UDP",
            "src_ip": ip_layer.src,
            "dst_ip": ip_layer.dst,
            "src_port": int(udp_layer.sport),
            "dst_port": int(udp_layer.dport),
            "length": _packet_length(packet),
            "info": f"UDP {ip_layer.src}:{udp_layer.sport} -> {ip_layer.dst}:{udp_layer.dport}",
        }
    )
    STATS["UDP"] += 1


def _parse_dns(packet: Any) -> None:
    if not packet.haslayer(IP) or not packet.haslayer(DNS):
        return

    ip_layer = packet[IP]
    dns_layer = packet[DNS]
    query_name = ""

    if dns_layer.qd:
        try:
            query_name = dns_layer.qd.qname.decode(errors="ignore").rstrip(".")
        except Exception:
            query_name = str(dns_layer.qd.qname)

    query_type = "Response" if int(getattr(dns_layer, "qr", 0)) else "Query"
    add_packet(
        {
            "protocol": "DNS",
            "src_ip": ip_layer.src,
            "dst_ip": ip_layer.dst,
            "query": query_name,
            "length": _packet_length(packet),
            "info": f"DNS {query_type}: {query_name or 'unknown-name'}",
        }
    )
    STATS["DNS"] += 1

    if int(getattr(dns_layer, "qr", 0)) == 0 and query_name:
        longest_label = max((len(label) for label in query_name.split(".")), default=0)
        if longest_label > DNS_LONG_THRESHOLD:
            add_threat(
                {
                    "id": threat_id("DNS", ip_layer.src),
                    "type": "Suspected DNS Exfiltration",
                    "severity": "HIGH",
                    "source": ip_layer.src,
                    "query": query_name,
                    "label_len": longest_label,
                    "mitre_id": "T1048.003",
                    "mitre_name": "Exfiltration Over DNS",
                    "detail": f"Long DNS label ({longest_label} chars) from {ip_layer.src}",
                }
            )


def _parse_icmp(packet: Any) -> None:
    if not packet.haslayer(IP) or not packet.haslayer(ICMP):
        return

    ip_layer = packet[IP]
    icmp_layer = packet[ICMP]
    icmp_name = {
        0: "Echo Reply",
        3: "Destination Unreachable",
        8: "Echo Request",
        11: "Time Exceeded",
    }.get(int(icmp_layer.type), f"Type {icmp_layer.type}")

    add_packet(
        {
            "protocol": "ICMP",
            "src_ip": ip_layer.src,
            "dst_ip": ip_layer.dst,
            "icmp_type": icmp_name,
            "length": _packet_length(packet),
            "info": f"ICMP {icmp_name}: {ip_layer.src} -> {ip_layer.dst}",
        }
    )
    STATS["ICMP"] += 1

    source_ip = ip_layer.src
    now = time.time()
    tracker = ICMP_FLOOD_TRACKER[source_ip]
    if now - tracker["first_seen"] > ICMP_FLOOD_WINDOW:
        tracker["count"] = 0
        tracker["first_seen"] = now
    elif tracker["first_seen"] == 0:
        tracker["first_seen"] = now
    tracker["count"] += 1

    if tracker["count"] >= ICMP_FLOOD_THRESHOLD:
        add_threat(
            {
                "id": threat_id("ICMP", source_ip),
                "type": "ICMP Flood",
                "severity": "MEDIUM",
                "source": source_ip,
                "target": ip_layer.dst,
                "pkt_count": tracker["count"],
                "mitre_id": "T1498",
                "mitre_name": "Network Denial of Service",
                "detail": f"{source_ip} sent {tracker['count']} ICMP packets in {ICMP_FLOOD_WINDOW}s",
            }
        )
        tracker["count"] = 0
        tracker["first_seen"] = now


def _handle_packet(packet: Any) -> None:
    if not SCAPY_AVAILABLE:
        return

    try:
        if packet.haslayer(ARP):
            _parse_arp(packet)
            return
        if packet.haslayer(DNS):
            _parse_dns(packet)
            return
        if packet.haslayer(TCP):
            _parse_tcp(packet)
            return
        if packet.haslayer(UDP):
            _parse_udp(packet)
            return
        if packet.haslayer(ICMP):
            _parse_icmp(packet)
            return
        STATS["Other"] += 1
    except Exception as exc:  # pragma: no cover - depends on packet data
        STATS["Parse_Errors"] += 1
        LOGGER.exception("Failed to parse packet: %s", exc)


def _sorted_ip_items(ip_map: dict[str, str]) -> list[tuple[str, str]]:
    def sort_key(item: tuple[str, str]):
        ip_value = item[0]
        try:
            return (0, ipaddress.ip_address(ip_value))
        except ValueError:
            return (1, ip_value)

    return sorted(ip_map.items(), key=sort_key)


def _build_arp_rows() -> list[dict[str, str]]:
    spoofed_ips = {
        threat.get("target_ip")
        for threat in THREATS
        if threat.get("mitre_id") == "T1557.002"
    }
    rows = []
    for ip_value, mac_value in _sorted_ip_items(ARP_TABLE):
        rows.append(
            {
                "ip": ip_value,
                "mac": mac_value,
                "status": "conflict detected" if ip_value in spoofed_ips else "stable",
            }
        )
    return rows


def get_results() -> dict[str, Any]:
    with LOCK:
        threat_copy = [dict(threat) for threat in THREATS]
        for threat in threat_copy:
            threat.pop("_ts", None)

        total_packets = sum(count for name, count in STATS.items() if name != "Parse_Errors")
        protocol_breakdown = [
            {"protocol": name, "count": count}
            for name, count in sorted(STATS.items(), key=lambda item: (-item[1], item[0]))
            if name != "Parse_Errors"
        ]

        return {
            "stats": {
                "total_packets": total_packets,
                "total_threats": len(THREATS),
                "critical": sum(1 for threat in THREATS if threat["severity"] == "CRITICAL"),
                "high": sum(1 for threat in THREATS if threat["severity"] == "HIGH"),
                "medium": sum(1 for threat in THREATS if threat["severity"] == "MEDIUM"),
                "arp_entries": len(ARP_TABLE),
                "capture_active": CAPTURE_ACTIVE,
                "scapy_available": SCAPY_AVAILABLE,
                "analyzed_at": now_str(),
                "capture_message": LAST_CAPTURE_MESSAGE,
            },
            "threats": threat_copy,
            "packets": list(reversed(PACKET_LOG[-50:])),
            "proto_dist": protocol_breakdown,
            "arp_table": _build_arp_rows(),
        }


def clear_all() -> None:
    reset_state()
    LOGGER.info("Cleared analyzer state")


def resolve_threat(threat_id_value: str) -> bool:
    with LOCK:
        for threat in THREATS:
            if threat["id"] == threat_id_value:
                threat["status"] = "RESOLVED"
                return True
    return False


def simulate_arp_spoof() -> dict[str, Any]:
    reset_state()
    LOGGER.info("Running demo ARP spoof scenario")

    timestamp = now_str()
    for host in DEMO_HOSTS:
        ARP_TABLE[host["ip"]] = host["mac"]
        add_packet(
            {
                "time": timestamp,
                "protocol": "ARP",
                "src_ip": host["ip"],
                "src_mac": host["mac"],
                "dst_ip": "broadcast",
                "op": "reply",
                "length": 42,
                "info": f"ARP reply: {host['ip']} is-at {host['mac']}",
            }
        )
        STATS["ARP"] += 1

    normal_packets = [
        {
            "protocol": "TCP",
            "src_ip": "192.168.1.10",
            "dst_ip": "8.8.8.8",
            "src_port": 54321,
            "dst_port": 443,
            "flags": "SYN",
            "length": 60,
            "info": "TCP 192.168.1.10 -> 8.8.8.8:443 [SYN]",
        },
        {
            "protocol": "DNS",
            "src_ip": "192.168.1.20",
            "dst_ip": "8.8.8.8",
            "length": 68,
            "query": "google.com",
            "info": "DNS Query: google.com",
        },
        {
            "protocol": "HTTP",
            "src_ip": "192.168.1.10",
            "dst_ip": "93.184.216.34",
            "src_port": 50000,
            "dst_port": 80,
            "flags": "PSH ACK",
            "length": 512,
            "info": "HTTP GET /index.html",
        },
        {
            "protocol": "ICMP",
            "src_ip": "192.168.1.1",
            "dst_ip": "192.168.1.10",
            "icmp_type": "Echo Request",
            "length": 84,
            "info": "ICMP Echo Request: 192.168.1.1 -> 192.168.1.10",
        },
        {
            "protocol": "UDP",
            "src_ip": "192.168.1.20",
            "dst_ip": "192.168.1.1",
            "src_port": 12345,
            "dst_port": 53,
            "length": 72,
            "info": "UDP 192.168.1.20:12345 -> 192.168.1.1:53",
        },
    ]

    for packet in normal_packets:
        add_packet(packet)
        STATS[packet["protocol"]] += 1

    attacker_mac = "de:ad:be:ef:00:01"
    add_packet(
        {
            "time": timestamp,
            "protocol": "ARP",
            "src_ip": "192.168.1.1",
            "src_mac": attacker_mac,
            "dst_ip": "192.168.1.10",
            "op": "reply",
            "length": 42,
            "info": f"Suspicious ARP reply: 192.168.1.1 claimed by {attacker_mac}",
        }
    )
    STATS["ARP"] += 1
    add_threat(
        {
            "id": "ARP-192168101-demo",
            "type": "ARP Cache Poisoning",
            "severity": "CRITICAL",
            "source": attacker_mac,
            "target_ip": "192.168.1.1",
            "old_mac": "aa:bb:cc:dd:ee:01",
            "new_mac": attacker_mac,
            "mitre_id": "T1557.002",
            "mitre_name": "ARP Cache Poisoning / MITM",
            "detail": "Gateway IP 192.168.1.1 changed MAC unexpectedly",
        }
    )

    for port in range(20, 36):
        add_packet(
            {
                "protocol": "TCP",
                "src_ip": "203.0.113.5",
                "dst_ip": "192.168.1.100",
                "src_port": 55000,
                "dst_port": port,
                "flags": "SYN",
                "length": 44,
                "info": f"TCP 203.0.113.5 -> 192.168.1.100:{port} [SYN]",
            }
        )
        STATS["TCP"] += 1
    add_threat(
        {
            "id": "SCAN-20301135-demo",
            "type": "Port Scan Detected",
            "severity": "HIGH",
            "source": "203.0.113.5",
            "target": "192.168.1.100",
            "ports_hit": 16,
            "mitre_id": "T1046",
            "mitre_name": "Network Service Discovery",
            "detail": "203.0.113.5 scanned ports 20 to 35 in a short burst",
        }
    )

    long_query = f"{'a' * 55}.evil-c2.com"
    add_packet(
        {
            "protocol": "DNS",
            "src_ip": "192.168.1.20",
            "dst_ip": "8.8.8.8",
            "length": 120,
            "query": long_query,
            "info": f"DNS Query: {long_query}",
        }
    )
    STATS["DNS"] += 1
    add_threat(
        {
            "id": "DNS-192168120-demo",
            "type": "Suspected DNS Exfiltration",
            "severity": "HIGH",
            "source": "192.168.1.20",
            "query": long_query,
            "label_len": 55,
            "mitre_id": "T1048.003",
            "mitre_name": "Exfiltration Over DNS",
            "detail": "Long DNS subdomain looked unusual for a normal workstation",
        }
    )

    return get_results()


def _validate_network(network_text: str):
    try:
        return ipaddress.ip_network(network_text, strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid IP range '{network_text}'. Use CIDR like 192.168.1.0/24.") from exc


def _has_admin_rights() -> bool:
    if os.name == "nt":
        try:  # pragma: no cover - depends on operating system
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None:
        return False
    return geteuid() == 0


def scan_ip_range(network_text: str, demo_mode: bool = False, timeout: int = 2) -> dict[str, Any]:
    network = _validate_network(network_text)

    if demo_mode or not SCAPY_AVAILABLE:
        hosts = []
        for host in DEMO_HOSTS:
            if ipaddress.ip_address(host["ip"]) in network:
                hosts.append(
                    {
                        "ip": host["ip"],
                        "mac": host["mac"],
                        "host": host["host"],
                        "status": "demo-host",
                    }
                )
        result = {
            "mode": "demo-scan",
            "network": str(network),
            "count": len(hosts),
            "hosts": hosts,
            "message": (
                "Scapy is not available in this environment, so sample host data is shown."
                if not SCAPY_AVAILABLE
                else "Demo scan mode uses the built-in sample network."
            ),
        }
        LOGGER.info("Completed demo scan for %s with %s hosts", network, len(hosts))
        return result

    if not _has_admin_rights():  # pragma: no cover - depends on local permissions
        raise PermissionError(
            "Real ARP scanning needs administrator/root privileges. Try demo mode if you only want a preview."
        )

    try:  # pragma: no cover - depends on local network access
        answered, _ = srp(
            Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(network)),
            timeout=timeout,
            verbose=False,
        )
    except PermissionError as exc:
        raise PermissionError(
            "Permission denied while sending ARP requests. Run the command with elevated privileges."
        ) from exc
    except OSError as exc:
        raise RuntimeError(f"Could not scan {network}: {exc}") from exc

    hosts = []
    for _, response in answered:
        hosts.append(
            {
                "ip": response.psrc,
                "mac": normalize_mac(response.hwsrc),
                "host": "",
                "status": "active",
            }
        )

    hosts.sort(key=lambda item: ipaddress.ip_address(item["ip"]))
    LOGGER.info("Completed live scan for %s with %s hosts", network, len(hosts))
    return {
        "mode": "live-scan",
        "network": str(network),
        "count": len(hosts),
        "hosts": hosts,
        "message": "Live ARP scan completed.",
    }


def format_scan_as_text(scan_result: dict[str, Any]) -> str:
    lines = [
        "Network Analyzer ARP - Scan Summary",
        "===================================",
        f"Target range : {scan_result['network']}",
        f"Scan mode    : {scan_result['mode']}",
        f"Hosts found  : {scan_result['count']}",
        f"Note         : {scan_result['message']}",
        "",
    ]

    if not scan_result["hosts"]:
        lines.append("No hosts matched this range.")
        return "\n".join(lines)

    lines.append(f"{'IP Address':<16} {'MAC Address':<18} {'Host':<15} Status")
    lines.append("-" * 65)
    for host in scan_result["hosts"]:
        lines.append(
            f"{host['ip']:<16} {host['mac']:<18} {host.get('host', '-'):<15} {host['status']}"
        )
    return "\n".join(lines)


def format_results_as_text(results: dict[str, Any]) -> str:
    stats = results["stats"]
    lines = [
        "Network Analyzer ARP - Summary",
        "==============================",
        f"Analyzed at   : {stats['analyzed_at']}",
        f"Total packets : {stats['total_packets']}",
        f"Threats       : {stats['total_threats']}",
        f"ARP entries   : {stats['arp_entries']}",
        f"Scapy ready   : {'yes' if stats['scapy_available'] else 'no'}",
        "",
        "Threat List",
        "-----------",
    ]

    if results["threats"]:
        for threat in results["threats"]:
            lines.append(
                f"- {threat['severity']}: {threat['type']} | source={threat.get('source', '-')}"
            )
    else:
        lines.append("No threats detected.")

    lines.extend(["", "IP to MAC Mapping", "-----------------"])
    if results["arp_table"]:
        lines.append(f"{'IP Address':<16} {'MAC Address':<18} Status")
        lines.append("-" * 50)
        for row in results["arp_table"]:
            lines.append(f"{row['ip']:<16} {row['mac']:<18} {row['status']}")
    else:
        lines.append("No ARP entries collected.")

    return "\n".join(lines)


def save_results(results: dict[str, Any], output_path: str | Path, output_format: str = "json") -> Path:
    output_file = Path(output_path)
    output_file.parent.mkdir(parents=True, exist_ok=True)

    if output_format == "json":
        output_file.write_text(json.dumps(results, indent=2), encoding="utf-8")
    elif output_format == "text":
        output_file.write_text(format_results_as_text(results), encoding="utf-8")
    else:
        raise ValueError("Output format must be 'json' or 'text'.")

    LOGGER.info("Saved analyzer output to %s", output_file)
    return output_file


def analyze_pcap(pcap_path: str | Path) -> dict[str, Any]:
    packet_file = Path(pcap_path)
    if not packet_file.exists():
        raise FileNotFoundError(f"PCAP file not found: {packet_file}")
    if not SCAPY_AVAILABLE:
        reason = SCAPY_IMPORT_ERROR or "Scapy is not installed."
        raise RuntimeError(f"PCAP analysis is unavailable right now. {reason}")

    reset_state()
    for packet in rdpcap(str(packet_file)):  # pragma: no cover - depends on local files
        _handle_packet(packet)

    LOGGER.info("Analyzed PCAP file %s", packet_file)
    return get_results()


def start_live_capture(iface: str | None = None, count: int = 0) -> tuple[bool, str]:
    global CAPTURE_ACTIVE, CAPTURE_THREAD, LAST_CAPTURE_MESSAGE

    if CAPTURE_ACTIVE:
        return False, "Capture is already running."
    if not SCAPY_AVAILABLE:
        LAST_CAPTURE_MESSAGE = "Scapy is missing, so live capture is unavailable."
        return False, LAST_CAPTURE_MESSAGE
    if not _has_admin_rights():  # pragma: no cover - depends on local permissions
        LAST_CAPTURE_MESSAGE = "Administrator/root privileges are required for live capture."
        return False, LAST_CAPTURE_MESSAGE

    CAPTURE_ACTIVE = True
    LAST_CAPTURE_MESSAGE = "Capture started."

    def _capture() -> None:  # pragma: no cover - depends on local network access
        global CAPTURE_ACTIVE, LAST_CAPTURE_MESSAGE
        try:
            sniff(
                iface=iface,
                prn=_handle_packet,
                store=False,
                stop_filter=lambda _packet: not CAPTURE_ACTIVE,
                count=count,
            )
            LAST_CAPTURE_MESSAGE = "Capture finished."
        except PermissionError:
            LAST_CAPTURE_MESSAGE = "Permission denied while starting live capture."
        except OSError as exc:
            LAST_CAPTURE_MESSAGE = f"Capture stopped: {exc}"
        finally:
            CAPTURE_ACTIVE = False

    CAPTURE_THREAD = threading.Thread(target=_capture, daemon=True)
    CAPTURE_THREAD.start()
    LOGGER.info("Started live capture on iface=%s", iface or "default")
    return True, LAST_CAPTURE_MESSAGE


def stop_live_capture() -> None:
    global CAPTURE_ACTIVE, LAST_CAPTURE_MESSAGE
    CAPTURE_ACTIVE = False
    LAST_CAPTURE_MESSAGE = "Capture stopped."
    LOGGER.info("Stopped live capture")
