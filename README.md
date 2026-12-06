# SOC Network Traffic Investigation Casebook

A small home lab where I generate a ping flood between two virtual machines, investigate it in Wireshark, and then write a Python script that finds the attacker automatically from the capture.

I built it to practise the part of SOC work that happens at the network layer: reading packets, telling normal traffic from an attack, and turning a manual finding into a repeatable check.

## The lab

| | Kali Linux | Ubuntu |
|---|---|---|
| Role | Attacker | Victim and sensor (Wireshark) |
| Version | Kali Rolling 2026.3 | Ubuntu 26.04.1 LTS |
| Lab IP (host-only) | 192.168.56.101 | 192.168.56.102 |
| Tools | ping, nmap, tshark 4.6.6 | Wireshark 4.6.4, tshark, Python 3 |

Both VMs run in VirtualBox on a Windows host. Each has two adapters: NAT for package downloads, and a host-only network that carries all the lab traffic. Nothing in the lab is exposed to the internet.

```
 Kali (attacker)                    Ubuntu (victim + Wireshark)
 192.168.56.101  ---- host-only ---> 192.168.56.102
        ping -f flood                   capture on enp0s8
```

## What the investigation found

I captured normal traffic first (ping, HTTP, a port scan), then ran `ping -f -c 5000` from Kali against Ubuntu.

- In Wireshark, the Endpoints window put 192.168.56.101 and 192.168.56.102 far above every other address, with more than 20,000 packets each (my capture contained two flood runs). Normal conversations in the same lab had a few dozen packets.
- The I/O Graph showed two sharp bursts above 1,500 packets per second against a flat baseline.
- The detection script flagged the attacker and left the victim alone, because it counts only ICMP echo requests (type 8), not the replies.

```
=== Packets per source IP (threshold > 1000) ===
[ALERT] 192.168.56.101   packets=5000    peak/sec=666    top_dst=192.168.56.102   proto=ICMP

[!] 1 suspicious IP(s) flagged - possible flood.
```

The same script on the normal capture reports 5 echo requests from that IP and no alert.

![Kali sends the flood](screenshots/18-ping-flood-kali.png)
![I/O graph with two bursts](screenshots/21-io-graph.png)
![Detector output](screenshots/22-detect-alert.png)

## Repository contents

```
detect_flood.py            pcap -> CSV (TShark) -> per-IP counts -> ALERT
generate_sample_csv.py     synthetic CSV to try the script without a capture
docs/
  01-lab-setup.md          VM setup, networking, installing Wireshark
  02-wireshark-basics.md   normal traffic, filters, TCP streams, statistics
  03-ping-flood-case.md    the case report: evidence, detection, recommendations
  04-troubleshooting.md    problems I hit and how I fixed them
screenshots/               evidence, numbered in the order I took it
```

## Using the script

Python 3 and TShark are the only requirements, there are no pip packages.

```bash
# from a capture
python3 detect_flood.py --pcap flood.pcapng --icmp-type 8 --threshold 1000

# from a CSV you already exported
python3 detect_flood.py --csv traffic.csv --icmp-type 8 --threshold 1000 --rate-threshold 500

# try it without any capture
python3 generate_sample_csv.py
python3 detect_flood.py --csv sample_traffic.csv --icmp-type 8 --threshold 1000
```

| Option | Meaning |
|---|---|
| `--threshold N` | flag an IP with more than N packets in total |
| `--rate-threshold N` | also flag an IP above N packets in any single second |
| `--protocol P` | count only one protocol, for example ICMP or TCP |
| `--icmp-type 8` | count only echo requests, so the victim's replies are ignored |
| `--report-out FILE` | write the flagged IPs to a Markdown file |

The exit code is 1 when something is flagged, so it can be used from other scripts.

## What I would add next

- Detect a SYN flood and port scans the same way (`tcp.flags.syn == 1 && tcp.flags.ack == 0`).
- Count packets in a sliding time window instead of only per second.
- Send alerts by email or to a chat webhook.
- Apply the ICMP rate limit from the case report on the victim and repeat the attack to confirm it works.

## Safety

The flood is only ever sent between my own VMs on an isolated host-only network. Do not point it at systems you do not own.
