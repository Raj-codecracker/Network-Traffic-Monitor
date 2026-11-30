"""Synthetic packet stream and traffic analytics."""
from __future__ import annotations

from datetime import datetime, timedelta
import random
import pandas as pd

PACKET_COLUMNS = ["timestamp", "source_ip", "destination_ip", "protocol", "length", "direction", "source_port", "destination_port", "info"]


def classify_protocol(source_port, destination_port, transport=""):
    ports = {int(port) for port in (source_port, destination_port) if port is not None}
    if 53 in ports:
        return "DNS"
    if ports & {80, 8000, 8008, 8080}:
        return "HTTP"
    if ports & {443, 8443}:
        return "HTTPS/TLS"
    transport = (transport or "").upper()
    return transport if transport in {"TCP", "UDP", "ICMP", "ARP", "IGMP"} else "Other"


def make_demo_packets(count=480, minutes=15, seed=21):
    """Return synthetic traffic; never represents real network observations."""
    rng = random.Random(seed)
    now = datetime.now().replace(microsecond=0)
    local = ["192.168.1.10", "192.168.1.12", "192.168.1.21", "10.0.0.8"]
    remote = ["8.8.8.8", "1.1.1.1", "142.250.72.14", "151.101.1.69", "203.0.113.42"]
    profiles = [
        ("DNS", 96, 220), ("HTTP", 180, 1450), ("HTTPS/TLS", 300, 1500),
        ("TCP", 60, 1300), ("UDP", 72, 1200), ("ICMP", 64, 180), ("ARP", 42, 64),
    ]
    weights = [13, 12, 34, 19, 13, 5, 4]
    rows = []
    for i in range(max(0, count)):
        protocol, low, high = rng.choices(profiles, weights=weights, k=1)[0]
        outbound = rng.random() < .53
        host, peer = rng.choice(local), rng.choice(remote)
        src, dst = (host, peer) if outbound else (peer, host)
        if protocol == "DNS":
            sport, dport = (rng.randint(40000, 62000), 53) if outbound else (53, rng.randint(40000, 62000))
        elif protocol in {"HTTP", "HTTPS/TLS"}:
            port = 80 if protocol == "HTTP" else 443
            sport, dport = (rng.randint(40000, 62000), port) if outbound else (port, rng.randint(40000, 62000))
        else:
            sport, dport = rng.randint(1024, 62000), rng.randint(1024, 62000)
        length = rng.randint(low, high)
        if minutes * .40 < i * minutes / max(count, 1) < minutes * .46 and i % 7 == 0:
            length = rng.randint(1350, 2200)
        rows.append({
            "timestamp": now - timedelta(seconds=rng.random() * minutes * 60),
            "source_ip": src, "destination_ip": dst, "protocol": protocol, "length": length,
            "direction": "Upload" if outbound else "Download", "source_port": sport,
            "destination_port": dport, "info": f"{protocol} traffic · {sport} → {dport}",
        })
    return pd.DataFrame(rows, columns=PACKET_COLUMNS).sort_values("timestamp").reset_index(drop=True)


def append_demo_packets(frame, count=5):
    new = make_demo_packets(count, minutes=1, seed=random.randint(1, 2_000_000))
    now = datetime.now().replace(microsecond=0)
    if not new.empty:
        new["timestamp"] = [now - timedelta(seconds=i * 3) for i in range(len(new))]
    return pd.concat([frame, new], ignore_index=True).sort_values("timestamp").tail(2500).reset_index(drop=True)


def summarize_traffic(frame):
    if frame.empty:
        return {"packets": 0, "bytes": 0, "upload": 0, "download": 0, "avg_size": 0, "protocols": 0}
    lengths = pd.to_numeric(frame["length"], errors="coerce").fillna(0)
    return {
        "packets": int(len(frame)), "bytes": int(lengths.sum()),
        "upload": int(lengths[frame["direction"] == "Upload"].sum()),
        "download": int(lengths[frame["direction"] == "Download"].sum()),
        "avg_size": int(lengths.mean()), "protocols": int(frame["protocol"].nunique()),
    }


def detect_anomalies(frame):
    """Transparent traffic heuristics; these are not ML or security verdicts."""
    if frame.empty:
        return []
    alerts = []
    lengths = pd.to_numeric(frame["length"], errors="coerce").fillna(0)
    jumbo = int((lengths > 1500).sum())
    if jumbo:
        alerts.append(f"{jumbo} packet(s) exceed 1500 bytes; check jumbo frames or encapsulation.")
    recent = frame.copy()
    recent["timestamp"] = pd.to_datetime(recent["timestamp"], errors="coerce")
    recent = recent.dropna(subset=["timestamp"])
    if len(recent) >= 20:
        windows = recent.set_index("timestamp").sort_index()["length"].resample("30s").sum()
        baseline = windows[windows > 0]
        if len(baseline) >= 4:
            median = float(baseline.median())
            mad = float((baseline - median).abs().median())
            spikes = baseline[baseline > median + max(4 * mad, median * 1.8, 20000)]
            if not spikes.empty:
                alerts.append(f"Traffic burst: one 30-second window reached {int(spikes.max()):,} bytes.")
    destinations = frame["destination_ip"].astype(str).value_counts()
    if not destinations.empty and int(destinations.iloc[0]) >= max(35, int(len(frame) * .30)):
        alerts.append(f"High packet concentration to {destinations.index[0]} ({int(destinations.iloc[0]):,} packets).")
    return alerts or ["No traffic anomalies crossed the current heuristic thresholds."]


def top_talkers(frame, limit=8):
    if frame.empty:
        return pd.DataFrame(columns=["IP address", "Packets", "Bytes"])
    src = frame.groupby("source_ip").agg(Packets=("length", "size"), Bytes=("length", "sum"))
    dst = frame.groupby("destination_ip").agg(Packets=("length", "size"), Bytes=("length", "sum"))
    result = src.add(dst, fill_value=0).sort_values("Bytes", ascending=False).head(limit)
    result.index.name = "IP address"
    return result.reset_index()
