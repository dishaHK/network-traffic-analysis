import random
import threading
import time
from collections import Counter, deque

from . import db
from .detection import Detector
from .packets import SCAPY_OK, demo_attack_packet, demo_packet, parse_packet, port_label

if SCAPY_OK:    
    from scapy.all import AsyncSniffer


def fmt_rate(bytes_per_sec):
    if bytes_per_sec >= 1024 * 1024:
        return f"{bytes_per_sec / 1048576:.1f} MB/s"
    return f"{bytes_per_sec / 1024:.1f} KB/s"


class LiveCapture:
    def __init__(self, emit):
        self.emit = emit
        self.lock = threading.Lock()
        self.running = False
        self.mode = "idle"
        self._stop = threading.Event()
        self._sniffer = None
        self._reset()

    def _reset(self):
        self.total = self.bytes = self.sec_packets = self.sec_bytes = 0
        self.protocols, self.ports, self.talkers = Counter(), Counter(), Counter()
        self.conns = {}
        self.timeline = deque(maxlen=60)
        self.alerts = []
        self.started = self.ended = None
        self.detector = Detector()

    # ----- control -----
    def status(self, message=""):
        return {"running": self.running, "mode": self.mode, "message": message}

    def start(self, demo=False):
        if self.running:
            return
        self._reset()
        self._stop = threading.Event()
        self.started = time.time()
        self.running = True
        mode, note = ("demo" if demo or not SCAPY_OK else "live"), ""

        if mode == "live":
            try:
                self._sniffer = AsyncSniffer(prn=self._on_packet, store=False)
                self._sniffer.start()
                time.sleep(0.8)
                if not self._sniffer.running or getattr(self._sniffer, "exception", None):
                    raise RuntimeError("sniffer did not start")
            except Exception:
                self._sniffer, mode = None, "demo"
                note = "Live capture needs Npcap and an administrator terminal. Showing simulated traffic instead."

        self.mode = mode
        if mode == "demo":
            threading.Thread(target=self._demo_loop, daemon=True).start()
        threading.Thread(target=self._ticker, daemon=True).start()
        self.emit("capture_status", self.status(note))

    def stop(self):
        if not self.running:
            return
        self._stop.set()
        self.running = False
        if self._sniffer is not None:
            try:
                self._sniffer.stop()
            except Exception:
                pass
            self._sniffer = None
        self.ended = time.time()
        self.emit("capture_status", self.status())

    # ----- data in -----
    def ingest(self, p):
        with self.lock:
            self.total += 1
            self.bytes += p["size"]
            self.sec_packets += 1
            self.sec_bytes += p["size"]
            self.protocols[p["proto"]] += 1
            if p["dport"] is not None:
                self.ports[p["dport"]] += 1
            if p["src"]:
                self.talkers[p["src"]] += 1
                self.conns[(p["src"], p["dst"])] = time.time()
            self.detector.feed(p)

    def _on_packet(self, pkt):
        if self._stop.is_set():
            return
        try:
            self.ingest(parse_packet(pkt))
        except Exception:
            pass

    def _demo_loop(self):
        kinds, i = ["syn", "scan"], 0
        next_attack, attack_end, current = time.time() + 20, 0, None
        while not self._stop.wait(0.1):
            now = time.time()
            for _ in range(random.randint(2, 9)):
                self.ingest(demo_packet())
            if now >= next_attack:
                current = (kinds[i % 2], f"203.0.113.{random.randint(2, 250)}")
                i += 1
                attack_end, next_attack = now + 6, now + 35
            if current and now < attack_end:
                for _ in range(40 if current[0] == "syn" else 12):
                    self.ingest(demo_attack_packet(*current))

    # ----- once per second -----
    def _ticker(self):
        stop = self._stop
        while not stop.wait(1):
            with self.lock:
                now = time.time()
                pps, bps = self.sec_packets, self.sec_bytes
                self.sec_packets = self.sec_bytes = 0
                self.timeline.append(pps)
                self.conns = {k: v for k, v in self.conns.items() if now - v < 30}
                new = self.detector.tick(now)
                if new:
                    try:
                        db.save_alerts(new, "live capture")
                    except Exception:
                        pass  # never let a database problem stop the capture
                self.alerts = (self.alerts + new)[-200:]
                payload = {
                    "total_packets": self.total,
                    "pps": pps,
                    "bandwidth": fmt_rate(bps),
                    "connections": len(self.conns),
                    "protocols": dict(self.protocols.most_common()),
                    "ports": {port_label(p): c for p, c in self.ports.most_common(8)},
                    "talkers": dict(self.talkers.most_common(5)),
                    "timeline": list(self.timeline),
                }
            self.emit("update_stats", payload)
            if new:
                self.emit("dos_alert", {"alerts": new})

    def summary(self):
        with self.lock:
            end = self.ended or time.time()
            return {
                "total_packets": self.total,
                "total_bytes": self.bytes,
                "duration": round(end - self.started, 1) if self.started else 0,
                "protocols": dict(self.protocols.most_common()),
                "ports": {port_label(p): c for p, c in self.ports.most_common(10)},
                "talkers": dict(self.talkers.most_common(10)),
                "alerts": list(self.alerts),
            }