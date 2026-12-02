import math
from collections import Counter

from .detection import Detector
from .packets import parse_packet, port_label

SIZE_BUCKETS = [(0, 100, "0-100"), (100, 300, "100-300"), (300, 600, "300-600"),
                (600, 1000, "600-1000"), (1000, 1400, "1000-1400"), (1400, 10 ** 9, "1400+")]


def analyze_pcap(path, filename):
    from scapy.all import PcapReader

    protocols, ports, src, dst = Counter(), Counter(), Counter(), Counter()
    sizes, per_sec = Counter(), Counter()
    total = total_bytes = 0
    first = last = None
    detector, alerts, current_sec = Detector(), [], None

    try:
        with PcapReader(path) as reader:
            for pkt in reader:
                try:
                    p = parse_packet(pkt)
                except Exception:
                    continue
                t = p["time"]
                first = t if first is None else first
                last = t
                total += 1
                total_bytes += p["size"]
                protocols[p["proto"]] += 1
                if p["dport"] is not None:
                    ports[p["dport"]] += 1
                if p["src"]:
                    src[p["src"]] += 1
                if p["dst"]:
                    dst[p["dst"]] += 1
                for lo, hi, label in SIZE_BUCKETS:
                    if lo <= p["size"] < hi:
                        sizes[label] += 1
                        break
                per_sec[int(t - first)] += 1

                sec = int(t)
                if current_sec is not None and sec != current_sec:
                    alerts += detector.tick(current_sec)
                current_sec = sec
                detector.feed(p)
        if current_sec is not None:
            alerts += detector.tick(current_sec)
    except Exception:
        raise ValueError("Could not read this file. Is it a valid .pcap or .pcapng capture?")

    if total == 0:
        raise ValueError("No packets were found in this file.")

    seconds = int(last - first) + 1
    values = [per_sec.get(i, 0) for i in range(seconds)]
    step = max(1, math.ceil(seconds / 300))
    labels = [f"{i}s" for i in range(0, seconds, step)]
    values = [sum(values[i:i + step]) for i in range(0, seconds, step)]

    return {
        "filename": filename,
        "total_packets": total,
        "total_bytes": total_bytes,
        "duration": round(last - first, 2),
        "avg_size": round(total_bytes / total),
        "protocols": dict(protocols.most_common()),
        "ports": {port_label(p): c for p, c in ports.most_common(10)},
        "talkers": dict(src.most_common(10)),
        "destinations": dict(dst.most_common(10)),
        "sizes": {label: sizes.get(label, 0) for _, _, label in SIZE_BUCKETS},
        "timeline": {"labels": labels, "values": values},
        "alerts": alerts[:200],
    }