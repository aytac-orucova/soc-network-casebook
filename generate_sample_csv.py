#!/usr/bin/env python3
"""Write a synthetic traffic CSV with the same columns as the TShark export.

Handy for trying detect_flood.py before you have a real capture. It only
writes a file, no packets are sent anywhere.
"""
import csv
import random
import time

ATTACKER, VICTIM = "192.168.56.101", "192.168.56.102"
HEADER = ["frame.number", "frame.time_epoch", "ip.src", "ip.dst",
          "_ws.col.protocol", "frame.len", "icmp.type"]

rows = []
t0 = time.time()
n = 1

# background traffic: a few hosts, low volume
for i in range(150):
    src = random.choice(["192.168.56.30", "192.168.56.31", VICTIM])
    dst = VICTIM if src != VICTIM else "192.168.56.30"
    proto = random.choice(["TCP", "DNS", "HTTP", "TLSv1.3"])
    rows.append([n, t0 + i * 0.4, src, dst, proto, random.randint(60, 1400), ""])
    n += 1

# ICMP flood: 5000 echo requests in about 5 seconds, each answered
for i in range(5000):
    ts = t0 + 20 + i * 0.001
    rows.append([n, ts, ATTACKER, VICTIM, "ICMP", 98, 8])
    n += 1
    rows.append([n, ts + 0.0001, VICTIM, ATTACKER, "ICMP", 98, 0])
    n += 1

rows.sort(key=lambda r: r[1])
with open("sample_traffic.csv", "w", newline="") as f:
    writer = csv.writer(f, quoting=csv.QUOTE_ALL)
    writer.writerow(HEADER)
    writer.writerows(rows)
print(f"Wrote sample_traffic.csv with {len(rows)} packets")
