"""
Generates a synthetic CSV matching the CICIDS2017 CICFlowMeter schema
(column names, including quirks like leading spaces and 'Label' values),
with embedded patterns for each detection rule:

  - PortScan: 10.0.0.50 -> 10.0.0.10, 30 distinct ports in 20 seconds
  - Brute force (SSH): 203.0.113.5 -> 10.0.0.20:22, 15 quick attempts in 30s
  - DoS: many flows from multiple sources -> 10.0.0.30:80 in 5 seconds
  - Lateral movement: 10.0.0.40 -> 6 internal hosts on SMB/RDP in 4 minutes
  - Data exfiltration: 10.0.0.60 -> 198.51.100.20, large total bytes in 5 min
  - A batch of normal BENIGN background traffic

This validates the full pipeline (ingestion -> detection -> alerts -> API
-> dashboard) end-to-end before real CICIDS2017 files are used.
"""

import csv
import random
from datetime import datetime, timedelta

OUT_PATH = "/home/claude/soc-dashboard/data/synthetic_test_data.csv"

# Real CICIDS2017 column headers (with their characteristic leading spaces)
COLUMNS = [
    "Flow ID", "Source IP", "Source Port", "Destination IP", "Destination Port",
    "Protocol", "Timestamp", "Flow Duration", "Total Fwd Packets",
    "Total Backward Packets", "Total Length of Fwd Packets",
    "Total Length of Bwd Packets", "Flow Bytes/s", "Flow Packets/s",
    "SYN Flag Count", "ACK Flag Count", "RST Flag Count", "FIN Flag Count",
    "Label",
]

rows = []

base_time = datetime(2017, 7, 5, 9, 0, 0)


def add_row(src_ip, src_port, dst_ip, dst_port, proto, ts, duration,
            fwd_pkts, bwd_pkts, fwd_bytes, bwd_bytes, bytes_s, pkts_s,
            syn, ack, rst, fin, label):
    rows.append([
        f"{src_ip}-{dst_ip}-{src_port}-{dst_port}-{proto}",
        src_ip, src_port, dst_ip, dst_port, proto,
        ts.strftime("%d/%m/%Y %H:%M:%S"),
        duration, fwd_pkts, bwd_pkts, fwd_bytes, bwd_bytes,
        bytes_s, pkts_s, syn, ack, rst, fin, label,
    ])


# --- 1. Port scan: 10.0.0.50 scans 10.0.0.10 across 30 ports in 20s ---
attacker = "10.0.0.50"
target = "10.0.0.10"
for i in range(30):
    ts = base_time + timedelta(seconds=i * 0.6)
    add_row(attacker, random.randint(40000, 60000), target, 1000 + i, 6,
            ts, 1000, 1, 1, 40, 0, 4000.0, 2.0, 1, 0, 1, 0, "PortScan")

# --- 2. Brute force SSH: 203.0.113.5 -> 10.0.0.20:22, 15 attempts in 30s ---
attacker2 = "203.0.113.5"
target2 = "10.0.0.20"
for i in range(15):
    ts = base_time + timedelta(minutes=5, seconds=i * 2)
    add_row(attacker2, random.randint(40000, 60000), target2, 22, 6,
            ts, 800000, 3, 2, 200, 150, 437.5, 6.25, 1, 1, 0, 1, "SSH-Patator")

# --- 3. DoS: multiple sources flood 10.0.0.30:80 in 5 seconds (150 flows) ---
target3 = "10.0.0.30"
dos_sources = [f"198.51.100.{i}" for i in range(10, 25)]  # 15 distinct sources
for i in range(150):
    ts = base_time + timedelta(minutes=10, seconds=i * 0.03)
    src = random.choice(dos_sources)
    add_row(src, random.randint(40000, 60000), target3, 80, 6,
            ts, 50000, 5, 0, 500, 0, 50000.0, 1500.0, 1, 0, 0, 0, "DDoS")

# --- 4. Lateral movement: 10.0.0.40 -> 6 internal hosts on SMB/RDP in 4 min ---
pivot = "10.0.0.40"
internal_targets = ["10.0.0.41", "10.0.0.42", "10.0.0.43", "10.0.0.44", "10.0.0.45", "10.0.0.46"]
admin_ports = [445, 3389, 445, 5985, 3389, 22]
for i, (host, port) in enumerate(zip(internal_targets, admin_ports)):
    ts = base_time + timedelta(minutes=20, seconds=i * 30)
    add_row(pivot, random.randint(40000, 60000), host, port, 6,
            ts, 2000000, 10, 8, 1500, 1200, 750.0, 9.0, 1, 1, 0, 1, "Infiltration")

# --- 5. Data exfiltration: 10.0.0.60 -> 198.51.100.20, large bytes in 5 min ---
exfil_src = "10.0.0.60"
exfil_dst = "198.51.100.20"
for i in range(10):
    ts = base_time + timedelta(minutes=30, seconds=i * 25)
    # ~8 MB per flow -> 80 MB total, exceeds 50MB threshold
    add_row(exfil_src, random.randint(40000, 60000), exfil_dst, 443, 6,
            ts, 5000000, 100, 50, 8_000_000.0, 200000.0, 1600000.0, 30.0,
            1, 1, 0, 1, "Botnet")

# --- 6. Benign background traffic (normal browsing) ---
benign_pairs = [
    ("10.0.0.100", "172.217.10.10", 443),
    ("10.0.0.101", "172.217.10.11", 443),
    ("10.0.0.102", "151.101.1.69", 80),
    ("10.0.0.103", "104.16.85.20", 443),
]
for i in range(40):
    ts = base_time + timedelta(minutes=random.randint(0, 40), seconds=random.randint(0, 59))
    src, dst, port = random.choice(benign_pairs)
    add_row(src, random.randint(40000, 60000), dst, port, 6,
            ts, random.randint(50000, 5000000), random.randint(2, 20),
            random.randint(2, 20), random.uniform(100, 5000),
            random.uniform(100, 5000), random.uniform(100, 10000),
            random.uniform(1, 20), 1, 1, 0, 1, "BENIGN")

# Shuffle to make it look like a real flow capture (not pre-sorted by attack)
random.shuffle(rows)

with open(OUT_PATH, "w", newline="") as f:
    writer = csv.writer(f)
    writer.writerow(COLUMNS)
    writer.writerows(rows)

print(f"Wrote {len(rows)} rows to {OUT_PATH}")
