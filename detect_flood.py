#!/usr/bin/env python3
"""
detect_flood.py - Simple SOC-style flood detector.

Workflow:
  1. (Optional) Convert a Wireshark capture (.pcap/.pcapng) to CSV using TShark.
  2. Read the CSV, count packets per source IP.
  3. Flag any source IP that exceeds a packet threshold (total and/or per second).

Usage examples:
  python3 detect_flood.py --pcap capture.pcapng --threshold 500
  python3 detect_flood.py --csv traffic.csv --threshold 500 --rate-threshold 100
  python3 detect_flood.py --csv traffic.csv --protocol ICMP --report-out report.md
"""
import argparse
import csv
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime

TSHARK_FIELDS = [
    "frame.number",
    "frame.time_epoch",
    "ip.src",
    "ip.dst",
    "_ws.col.Protocol",
    "frame.len",
    "icmp.type",
]


def pcap_to_csv(pcap_path, csv_path):
    """Use TShark to export selected fields of every packet into a CSV file."""
    if shutil.which("tshark") is None:
        sys.exit("[!] tshark not found. Install it: sudo apt install tshark")
    cmd = ["tshark", "-r", pcap_path, "-T", "fields",
           "-E", "header=y", "-E", "separator=,", "-E", "quote=d"]
    for f in TSHARK_FIELDS:
        cmd += ["-e", f]
    print(f"[*] Running: {' '.join(cmd)}")
    with open(csv_path, "w", newline="") as out:
        res = subprocess.run(cmd, stdout=out, stderr=subprocess.PIPE, text=True)
    if res.returncode != 0:
        sys.exit(f"[!] tshark failed: {res.stderr.strip()}")
    print(f"[+] CSV written to {csv_path}")


def analyze(csv_path, protocol=None, icmp_type=None):
    total = Counter()
    per_second = defaultdict(Counter)   # ip -> {second: count}
    dst_of = defaultdict(Counter)       # ip -> {dst: count}
    proto_of = defaultdict(Counter)     # ip -> {proto: count}
    with open(csv_path, newline="") as fh:
        for row in csv.DictReader(fh):
            src = (row.get("ip.src") or "").strip()
            if not src:
                continue
            proto = (row.get("_ws.col.Protocol") or "").strip()
            if protocol and proto.upper() != protocol.upper():
                continue
            if icmp_type is not None and (row.get("icmp.type") or "").strip() != str(icmp_type):
                continue
            try:
                sec = int(float(row.get("frame.time_epoch") or 0))
            except ValueError:
                sec = 0
            total[src] += 1
            per_second[src][sec] += 1
            dst_of[src][(row.get("ip.dst") or "").strip()] += 1
            proto_of[src][proto] += 1
    return total, per_second, dst_of, proto_of


def main():
    ap = argparse.ArgumentParser(description="Flag IPs that send too many packets.")
    ap.add_argument("--pcap", help="Wireshark capture to convert with TShark")
    ap.add_argument("--csv", help="CSV file (output of TShark, or existing)")
    ap.add_argument("--threshold", type=int, default=500,
                    help="Flag IPs with more than this many packets in total")
    ap.add_argument("--rate-threshold", type=int, default=0,
                    help="Also flag IPs exceeding this many packets in any 1 second (0=off)")
    ap.add_argument("--protocol", help="Only count this protocol (e.g. ICMP, TCP)")
    ap.add_argument("--icmp-type", type=int, default=None,
                    help="Only count this ICMP type (8 = echo request); ignores echo replies")
    ap.add_argument("--report-out", help="Write a Markdown findings file")
    args = ap.parse_args()

    if not args.pcap and not args.csv:
        ap.error("provide --pcap or --csv")
    csv_path = args.csv or "traffic.csv"
    if args.pcap:
        pcap_to_csv(args.pcap, csv_path)

    total, per_second, dst_of, proto_of = analyze(csv_path, args.protocol, args.icmp_type)
    if not total:
        sys.exit("[!] No IP packets found in CSV.")

    print(f"\n=== Packets per source IP (threshold > {args.threshold}) ===")
    flagged = []
    for ip, cnt in total.most_common():
        peak = max(per_second[ip].values())
        over_total = cnt > args.threshold
        over_rate = args.rate_threshold and peak > args.rate_threshold
        mark = "ALERT" if (over_total or over_rate) else "ok"
        top_dst = dst_of[ip].most_common(1)[0][0]
        top_proto = proto_of[ip].most_common(1)[0][0]
        print(f"[{mark:5}] {ip:<16} packets={cnt:<7} peak/sec={peak:<6} "
              f"top_dst={top_dst:<16} proto={top_proto}")
        if mark == "ALERT":
            flagged.append((ip, cnt, peak, top_dst, top_proto))

    print()
    if flagged:
        print(f"[!] {len(flagged)} suspicious IP(s) flagged - possible flood.")
    else:
        print("[+] No IP exceeded the thresholds.")

    if args.report_out:
        with open(args.report_out, "w") as r:
            r.write(f"# Flood detection findings\n\nGenerated: {datetime.now():%Y-%m-%d %H:%M}\n\n")
            r.write(f"Threshold: {args.threshold} packets total"
                    f"{', ' + str(args.rate_threshold) + '/sec' if args.rate_threshold else ''}\n\n")
            r.write("| Source IP | Packets | Peak/sec | Top destination | Protocol |\n|---|---|---|---|---|\n")
            for row in flagged:
                r.write("| " + " | ".join(str(x) for x in row) + " |\n")
            if not flagged:
                r.write("| none | | | | |\n")
        print(f"[+] Findings written to {args.report_out}")

    sys.exit(1 if flagged else 0)


if __name__ == "__main__":
    main()
