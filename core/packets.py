import random
import time

try:
    from scapy.all import ARP, DNS, ICMP, IP, TCP, UDP, IPv6
    SCAPY_OK = True
except Exception:  # scapy missing or Npcap problems at import time
    SCAPY_OK = False

PORT_NAMES = {
    20: "FTP", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    67: "DHCP", 80: "HTTP", 110: "POP3", 123: "NTP", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 993: "IMAPS", 3306: "MySQL", 3389: "RDP", 5000: "Flask", 8080: "HTTP-alt",
}


def port_label(port):
    name = PORT_NAMES.get(port)
    return f"{port} ({name})" if name else str(port)


def parse_packet(pkt):
    """Turn a scapy packet into a small dict used by every other module."""
    info = {"time": float(pkt.time), "size": len(pkt), "src": None, "dst": None,
            "proto": "Other", "dport": None, "flags": ""}
    if pkt.haslayer(IP):
        info["src"], info["dst"] = pkt[IP].src, pkt[IP].dst
    elif pkt.haslayer(IPv6):
        info["src"], info["dst"] = pkt[IPv6].src, pkt[IPv6].dst
    elif pkt.haslayer(ARP):
        info["src"], info["dst"], info["proto"] = pkt[ARP].psrc, pkt[ARP].pdst, "ARP"
        return info
    else:
        return info

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        info["dport"], info["flags"] = tcp.dport, str(tcp.flags)
        ports = {tcp.sport, tcp.dport}
        info["proto"] = "HTTPS" if 443 in ports else "HTTP" if 80 in ports else "TCP"
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        info["dport"] = udp.dport
        info["proto"] = "DNS" if (pkt.haslayer(DNS) or 53 in (udp.sport, udp.dport)) else "UDP"
    elif pkt.haslayer(ICMP):
        info["proto"] = "ICMP"
    return info


# ---------- simulated traffic (demo mode) ----------
_INTERNAL = [f"192.168.1.{i}" for i in range(10, 30)]
_EXTERNAL = ["142.250.190.46", "151.101.1.69", "104.16.132.229", "20.190.151.9",
             "13.107.42.14", "8.8.8.8", "1.1.1.1"]
_MIX = [("HTTPS", 443, 45), ("HTTP", 80, 10), ("DNS", 53, 18), ("TCP", 22, 4),
        ("TCP", 3389, 3), ("UDP", 123, 5), ("ICMP", None, 7), ("TCP", 8080, 4)]


def demo_packet():
    proto, dport, _ = random.choices(_MIX, weights=[m[2] for m in _MIX])[0]
    a, b = random.choice(_INTERNAL), random.choice(_EXTERNAL)
    src, dst = (a, b) if random.random() < 0.7 else (b, a)
    return {"time": time.time(), "size": random.choice([66, 74, 98, 120, 340, 590, 1200, 1440]) + random.randint(0, 40),
            "src": src, "dst": dst, "proto": proto, "dport": dport,
            "flags": "A" if proto in ("TCP", "HTTP", "HTTPS") else ""}


def demo_attack_packet(kind, attacker):
    dport = 80 if kind == "syn" else random.randint(1, 1024)
    return {"time": time.time(), "size": 60, "src": attacker, "dst": "192.168.1.10",
            "proto": "TCP", "dport": dport, "flags": "S"}