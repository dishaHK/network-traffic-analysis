from collections import Counter, defaultdict
from datetime import datetime

from .ml_detection import LABELS, ml

# MITRE ATT&CK technique for each alert type, and how serious it is.
MITRE = {"DoS": "T1498", "SYN flood": "T1499.001", "Port scan": "T1046",
         "Host sweep": "T1018", "Brute force login": "T1110"}
SEVERITY = {"DoS": "High", "SYN flood": "High", "Port scan": "Medium"}
# For ML-only alerts, the most unusual feature decides the technique.
ML_MITRE = {"ports": "T1046", "dsts": "T1018", "pps": "T1498", "syn": "T1499.001"}


class Detector:
    """Looks at one second of traffic at a time and raises alerts.

    Rules: thresholds per source IP per second (change them to tune sensitivity).
    ML: an Isolation Forest scores every active source (see ml_detection.py).
    """

    def __init__(self, flood_pps=1500, syn_pps=250, scan_ports=20, cooldown=10, use_ml=True):
        self.flood_pps = flood_pps
        self.syn_pps = syn_pps
        self.scan_ports = scan_ports
        self.cooldown = cooldown
        self.use_ml = use_ml
        self.last_alert = {}
        self._reset()

    def _reset(self):
        self.count, self.bytes, self.syn = Counter(), Counter(), Counter()
        self.syn_ports = defaultdict(set)
        self.ports = defaultdict(set)
        self.dsts = defaultdict(set)

    def feed(self, p):
        src = p.get("src")
        if not src:
            return
        self.count[src] += 1
        self.bytes[src] += p.get("size", 0)
        if p.get("dport") is not None:
            self.ports[src].add(p["dport"])
        if p.get("dst"):
            self.dsts[src].add(p["dst"])
        if p.get("flags") == "S":
            self.syn[src] += 1
            if p.get("dport") is not None:
                self.syn_ports[src].add(p["dport"])

    def _features(self):
        return {ip: [n, self.bytes[ip], self.syn[ip], len(self.ports[ip]), len(self.dsts[ip]),
                     self.bytes[ip] / n] for ip, n in self.count.items()}

    def tick(self, now):
        found = []
        for ip, n in self.count.items():
            if n >= self.flood_pps:
                found.append(("DoS", ip, f"High traffic from {ip}: {n} packets in 1 second. Possible DoS attack."))
        for ip, n in self.syn.items():
            if n >= self.syn_pps:
                found.append(("SYN flood", ip, f"{n} SYN packets from {ip} in 1 second. Possible SYN flood."))
        for ip, ports in self.syn_ports.items():
            if len(ports) >= self.scan_ports:
                found.append(("Port scan", ip, f"{ip} probed {len(ports)} different ports in 1 second. Possible port scan."))

        ml_hits = ml.analyze(self._features()) if self.use_ml else {}
        features = self._features() if ml_hits else {}
        self._reset()

        stamp = datetime.fromtimestamp(now).strftime("%H:%M:%S")
        alerts, rule_ips = [], set()
        for kind, ip, message in found:
            rule_ips.add(ip)
            if not self._allowed((kind, ip), now):
                continue
            hit = ml_hits.get(ip)
            alerts.append({"type": kind, "ip": ip, "message": message, "time": stamp,
                           "severity": SEVERITY.get(kind, "Medium"), "mitre": MITRE.get(kind),
                           "detector": "rule+ml" if hit else "rule", "score": hit["score"] if hit else None})

        for ip, hit in ml_hits.items():
            if ip in rule_ips or not self._allowed(("ML anomaly", ip), now):
                continue
            pps, _, syn, ports, dsts, _ = features[ip]
            message = (f"ML anomaly: {ip} sent {int(pps)} packets to {int(dsts)} hosts on {int(ports)} ports in 1 second "
                       f"({int(syn)} SYN). Most unusual: {LABELS[hit['feature']]}. Score {hit['score']}.")
            alerts.append({"type": "ML anomaly", "ip": ip, "message": message, "time": stamp,
                           "severity": "High" if hit["score"] < -0.1 else "Medium",
                           "mitre": ML_MITRE.get(hit["feature"]), "detector": "ml", "score": hit["score"]})
        return alerts

    def _allowed(self, key, now):
        if now - self.last_alert.get(key, -1e12) < self.cooldown:
            return False
        self.last_alert[key] = now
        return True