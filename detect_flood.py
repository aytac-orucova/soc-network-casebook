#!/usr/bin/env python3
"""
detect_flood.py - flag source IPs that send more packets than a threshold.

Pipeline:  capture (.pcap/.pcapng)  ->  TShark  ->  CSV  ->  per-IP counts  ->  ALERT

Examples:
  python3 detect_flood.py --pcap flood.pcapng --icmp-type 8 --threshold 1000
  python3 detect_flood.py --csv traffic.csv --icmp-type 8 --threshold 1000 --rate-threshold 500
  python3 detect_flood.py --pcap capture.pcapng --protocol TCP --threshold 2000 --report-out findings.md

Exit code is 1 when at least one IP is flagged, 0 otherwise, so the script can
be dropped into a cron job or a shell pipeline.

Note: the capture is streamed to TShark over stdin (tshark -r -) instead of
being opened by TShark itself. On Ubuntu the AppArmor profile for tshark blocks
reads from the home directory, see docs/04-troubleshooting.md.
"""
import argparse
import csv
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime

# The protocol column is called _ws.col.protocol in current TShark and
# _ws.col.Protocol in older releases. Try the new name first.
PROTO_FIELD_CANDIDATES = ["_ws.col.protocol", "_ws.col.Protocol"]
OTHER_FIELDS = ["frame.number", "frame.time_epoch", "ip.src", "ip.dst",
                "frame.len", "icmp.type"]


def run_tshark(pcap_path, proto_field):
    cmd = ["tshark", "-r", "-", "-T", "fields",
           "-E", "header=y", "-E", "separator=,", "-E", "quote=d"]
    for field in OTHER_FIELDS[:4] + [proto_field] + OTHER_FIELDS[4:]:
        cmd += ["-e", field]
    with open(pcap_path, "rb") as src:
        return subprocess.run(cmd, stdin=src, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True)


def pcap_to_csv(pcap_path, csv_path):
    """Export selected packet fields to CSV with TShark."""
    if shutil.which("tshark") is None:
        sys.exit("[!] tshark not found. Install it with: sudo apt install tshark")
    print(f"[*] Converting {pcap_path} with tshark")
    result = None
    for proto_field in PROTO_FIELD_CANDIDATES:
        result = run_tshark(pcap_path, proto_field)
        if result.stdout.strip():
            break  # got data; otherwise this field name was probably rejected, try the next
    if not result.stdout.strip():
        sys.exit(f"[!] tshark produced no output: {result.stderr.strip()}")
    if result.returncode != 0:
        print(f"[!] tshark warning (continuing with partial data): "
              f"{result.stderr.strip().splitlines()[-1]}")
    with open(csv_path, "w", newline="") as out:
        out.write(result.stdout)
    print(f"[+] CSV written to {csv_path}")


def get_proto(row):
    return (row.get("_ws.col.protocol") or row.get("_ws.col.Protocol") or "").strip()


def analyze(csv_path, protocol=None, icmp_type=None):
    total = Counter()
    per_second = defaultdict(Counter)   # ip -> {second: packets}
    dst_of = defaultdict(Counter)       # ip -> {destination: packets}
    proto_of = defaultdict(Counter)     # ip -> {protocol: packets}
    with open(csv_path, newline="") as fh:
        for row in csv.DictReader(fh):
            src = (row.get("ip.src") or "").strip()
            if not src:
                continue
            proto = get_proto(row)
            if protocol and proto.upper() != protocol.upper():
                continue
            if icmp_type is not None and (row.get("icmp.type") or "").strip() != str(icmp_type):
                continue
            try:
                second = int(float(row.get("frame.time_epoch") or 0))
            except ValueError:
                second = 0
            total[src] += 1
            per_second[src][second] += 1
            dst_of[src][(row.get("ip.dst") or "").strip()] += 1
            proto_of[src][proto or "-"] += 1
    return total, per_second, dst_of, proto_of


def main():
    ap = argparse.ArgumentParser(description="Flag source IPs that send too many packets.")
    ap.add_argument("--pcap", help="capture file to convert with TShark")
    ap.add_argument("--csv", help="CSV file (TShark export), used as is or written to")
    ap.add_argument("--threshold", type=int, default=500,
                    help="flag IPs with more than this many packets in total (default 500)")
    ap.add_argument("--rate-threshold", type=int, default=0,
                    help="also flag IPs above this many packets in any single second (0 = off)")
    ap.add_argument("--protocol", help="count only this protocol, e.g. ICMP or TCP")
    ap.add_argument("--icmp-type", type=int, default=None,
                    help="count only this ICMP type; 8 = echo request, ignores replies")
    ap.add_argument("--report-out", help="write the flagged IPs to a Markdown file")
    args = ap.parse_args()

    if not args.pcap and not args.csv:
        ap.error("give --pcap or --csv")
    csv_path = args.csv or "traffic.csv"
    if args.pcap:
        pcap_to_csv(args.pcap, csv_path)

    total, per_second, dst_of, proto_of = analyze(csv_path, args.protocol, args.icmp_type)
    if not total:
        sys.exit("[!] No matching IP packets found in the CSV.")

    print(f"\n=== Packets per source IP (threshold > {args.threshold}) ===")
    flagged = []
    for ip, count in total.most_common():
        peak = max(per_second[ip].values())
        over_total = count > args.threshold
        over_rate = args.rate_threshold and peak > args.rate_threshold
        status = "ALERT" if (over_total or over_rate) else "ok"
        top_dst = dst_of[ip].most_common(1)[0][0]
        top_proto = proto_of[ip].most_common(1)[0][0]
        print(f"[{status:5}] {ip:<16} packets={count:<7} peak/sec={peak:<6} "
              f"top_dst={top_dst:<16} proto={top_proto}")
        if status == "ALERT":
            flagged.append((ip, count, peak, top_dst, top_proto))

    print()
    if flagged:
        print(f"[!] {len(flagged)} suspicious IP(s) flagged - possible flood.")
    else:
        print("[+] No IP exceeded the thresholds.")

    if args.report_out:
        with open(args.report_out, "w") as report:
            report.write("# Flood detection findings\n\n")
            report.write(f"Generated: {datetime.now():%Y-%m-%d %H:%M}\n\n")
            report.write(f"Threshold: more than {args.threshold} packets in total")
            if args.rate_threshold:
                report.write(f", or more than {args.rate_threshold} in one second")
            report.write("\n\n| Source IP | Packets | Peak/sec | Top destination | Protocol |\n"
                         "|---|---|---|---|---|\n")
            for row in flagged:
                report.write("| " + " | ".join(str(x) for x in row) + " |\n")
            if not flagged:
                report.write("| none | | | | |\n")
        print(f"[+] Findings written to {args.report_out}")

    sys.exit(1 if flagged else 0)


if __name__ == "__main__":
    main()
