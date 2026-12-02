#!/usr/bin/env python3
"""Generate a SYNTHETIC traffic CSV (same columns as the tshark export)
so you can test detect_flood.py before you have a real capture.
No real network traffic is produced."""
import csv
import random
import time

ATTACKER, VICTIM = "192.168.56.10", "192.168.56.20"
rows = []
t0 = time.time()
n = 1

# Normal background traffic: a few hosts, low volume
for i in range(150):
    src = random.choice(["192.168.56.30", "192.168.56.31", VICTIM])
    dst = VICTIM if src != VICTIM else "192.168.56.30"
    proto = random.choice(["TCP", "DNS", "HTTP", "TLSv1.3"])
    rows.append([n, t0 + i * 0.4, src, dst, proto, random.randint(60, 1400), ""])
    n += 1

# Synthetic ICMP flood: ~2000 echo requests in ~5 seconds
for i in range(2000):
    rows.append([n, t0 + 20 + i * 0.0025, ATTACKER, VICTIM, "ICMP", 98, 8])
    n += 1
    rows.append([n, t0 + 20 + i * 0.0025 + 0.0001, VICTIM, ATTACKER, "ICMP", 98, 0])
    n += 1

rows.sort(key=lambda r: r[1])
with open("sample_traffic.csv", "w", newline="") as f:
    w = csv.writer(f, quoting=csv.QUOTE_ALL)
    w.writerow(["frame.number", "frame.time_epoch", "ip.src", "ip.dst",
                "_ws.col.Protocol", "frame.len", "icmp.type"])
    w.writerows(rows)
print("Wrote sample_traffic.csv with", len(rows), "packets")
