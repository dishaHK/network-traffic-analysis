"""Machine-learning anomaly detection (Isolation Forest).

Every second, each source IP is turned into 6 numbers (packets/s, bytes/s, SYN count,
unique ports, unique hosts, average packet size). The model is trained on a synthetic
picture of "normal" traffic and flags sources that look unlike it. This catches things
the fixed rules miss, such as slow port scans and host sweeps.

If scikit-learn is not installed, ML is switched off and the rules keep working.
"""
import numpy as np

try:
    from sklearn.ensemble import IsolationForest
    SK_OK = True
except Exception:
    SK_OK = False

FEATURES = ("pps", "bytes", "syn", "ports", "dsts", "avg_size")
LABELS = {"pps": "packet rate", "bytes": "data rate", "syn": "SYN packets",
          "ports": "different ports", "dsts": "different hosts", "avg_size": "packet size"}
MIN_PPS = 5  # ignore sources with almost no traffic in that second


def baseline(n=6000, seed=7):
    """Synthetic normal traffic: web/DNS style sources plus some bulk transfers."""
    rng = np.random.default_rng(seed)
    pps = np.clip(rng.lognormal(np.log(8), 1.0, n), MIN_PPS, 400).round()
    size = np.clip(rng.normal(520, 280, n), 60, 1500)
    syn = rng.binomial(pps.astype(int), 0.06).astype(float)
    ports = np.minimum(pps, 1 + rng.poisson(1.5, n))
    dsts = np.minimum(pps, 1 + rng.poisson(1.2, n))
    bulk = rng.random(n) < 0.10
    k = int(bulk.sum())
    pps[bulk] = np.clip(rng.lognormal(np.log(300), 0.8, k), 50, 1400).round()
    size[bulk] = np.clip(rng.normal(1350, 120, k), 900, 1500)
    syn[bulk], ports[bulk], dsts[bulk] = 0, 1, 1
    return np.column_stack([pps, pps * size, syn, ports, dsts, size])


class MLDetector:
    def __init__(self):
        self.ready = False
        if SK_OK:
            self.fit(baseline())

    def fit(self, X):
        """Train on rows of [pps, bytes, syn, ports, dsts, avg_size]. Call this to use your own baseline."""
        Z = np.log1p(np.asarray(X, dtype=float))
        self.mean, self.std = Z.mean(axis=0), Z.std(axis=0) + 1e-6
        self.model = IsolationForest(n_estimators=200, random_state=7).fit(Z)
        scores = self.model.decision_function(Z)
        self.threshold = float(np.percentile(scores, 0.5))
        self.ready = True

    def analyze(self, rows):
        """rows: {ip: [pps, bytes, syn, ports, dsts, avg_size]} -> {ip: {score, feature}} for anomalies only."""
        rows = {ip: v for ip, v in rows.items() if v[0] >= MIN_PPS}
        if not self.ready or not rows:
            return {}
        ips = list(rows)
        Z = np.log1p(np.array([rows[ip] for ip in ips], dtype=float))
        scores = self.model.decision_function(Z)
        z = (Z - self.mean) / self.std
        explain = [0, 2, 3, 4, 5]  # bytes is just pps x size, so skip it when explaining
        out = {}
        for ip, s, zi in zip(ips, scores, z):
            if s < self.threshold:
                top = explain[int(np.argmax(np.abs(zi[explain])))]
                out[ip] = {"score": round(float(s), 3), "feature": FEATURES[top]}
        return out


ml = MLDetector()