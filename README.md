# Network Traffic Investigation Casebook (Wireshark + TShark + Python)

A beginner SOC analyst project: capture network traffic in an isolated lab, investigate it in Wireshark,
export it with TShark, and detect a ping flood automatically with Python.

> **Scope / ethics:** Run all attack traffic only between your own VMs on an isolated
> host-only/internal network. Never send flood traffic to systems you do not own.

## 1. Lab topology

| VM | Role | Example IP |
|---|---|---|
| Kali Linux | Attacker (sends ICMP flood) | 192.168.56.10 |
| Ubuntu | Victim + monitoring (Wireshark/TShark) | 192.168.56.20 |

- Hypervisor: VirtualBox / VMware.
- Network: **Host-only** or **Internal Network** adapter on both VMs (no internet exposure).
- Verify: `ping 192.168.56.20` from Kali.

## 2. Install Wireshark on Ubuntu

```bash
sudo apt update
sudo apt install -y wireshark tshark
# allow non-root capture (answer "Yes" in the prompt), then re-login
sudo usermod -aG wireshark $USER
```

## 3. Generate normal (dummy) traffic

On Ubuntu while capturing:

```bash
ping -c 5 8.8.8.8            # ICMP
nslookup example.com         # DNS
curl http://example.com      # HTTP (cleartext, good for Follow TCP Stream)
python3 -m http.server 8000  # then from Kali: curl http://192.168.56.20:8000
```

## 4. Wireshark essentials

**Capture filter** (applied before capture, BPF syntax): `host 192.168.56.10`, `icmp`, `port 80`

**Display filters** (applied after capture):

| Goal | Filter |
|---|---|
| Single host | `ip.addr == 192.168.56.10` |
| Source / destination only | `ip.src == 192.168.56.10` / `ip.dst == 192.168.56.20` |
| ICMP only | `icmp` |
| Echo requests / replies | `icmp.type == 8` / `icmp.type == 0` |
| TCP / UDP | `tcp` / `udp` |
| DNS | `dns` |
| HTTP | `http` |
| Specific port | `tcp.port == 80` |
| SYN packets (scan/flood hint) | `tcp.flags.syn == 1 && tcp.flags.ack == 0` |
| TCP problems | `tcp.analysis.retransmission \|\| tcp.analysis.flags` |
| Combine | `ip.src == 192.168.56.10 && icmp` |
| Exclude | `!(arp \|\| dns)` |
| Search in payload | `frame contains "password"` |

**Follow a TCP stream:** right-click a TCP packet -> *Follow -> TCP Stream* (Ctrl+Alt+Shift+T),
or filter with `tcp.stream eq 0`. Useful for reading cleartext HTTP sessions.

**Useful menus:** *Statistics -> Conversations*, *Statistics -> Endpoints*,
*Statistics -> Protocol Hierarchy*, *Statistics -> I/O Graphs* (shows the flood as a spike).

## 5. Run the attack (lab only)

On Kali:

```bash
sudo ping -f -c 5000 192.168.56.20     # ICMP flood (-f needs root)
```

Capture on Ubuntu at the same time:

```bash
sudo tshark -i eth0 -w capture.pcapng -a duration:60
```

What to look for in Wireshark: thousands of `icmp.type == 8` from one source in seconds,
a huge spike in I/O Graph, one top talker in *Statistics -> Endpoints*.

## 6. Python automation

Files:
- `detect_flood.py` - converts pcap to CSV via TShark, counts packets per source IP, flags IPs above a threshold.
- `generate_sample_csv.py` - makes a synthetic CSV to test the script without a real capture.

```bash
# Real capture
python3 detect_flood.py --pcap capture.pcapng --threshold 500 --report-out findings.md

# Test with sample data
python3 generate_sample_csv.py
python3 detect_flood.py --csv sample_traffic.csv --threshold 500 --rate-threshold 200
```

The TShark export used by the script:

```bash
tshark -r capture.pcapng -T fields -E header=y -E separator=, -E quote=d \
  -e frame.number -e frame.time_epoch -e ip.src -e ip.dst -e _ws.col.Protocol -e frame.len -e icmp.type > traffic.csv
```

## 7. Investigation report (fill in after your real run)

| Field | Value |
|---|---|
| Date / analyst | |
| Capture file | capture.pcapng |
| Time window | |
| Attacker IP | |
| Victim IP | |
| Protocol | ICMP (echo request, type 8) |
| Total packets from attacker | |
| Peak packets/second | |
| Detection method | Wireshark Endpoints + `detect_flood.py` threshold |
| Evidence (screenshots) | `screenshots/` |
| Conclusion | |
| Recommendations | Rate-limit ICMP (iptables/firewall), alert on pps threshold, block source IP, IDS rule |

Example mitigation on the victim:

```bash
sudo iptables -A INPUT -p icmp --icmp-type echo-request -m limit --limit 10/s -j ACCEPT
sudo iptables -A INPUT -p icmp --icmp-type echo-request -j DROP
```

## 8. Possible improvements
- Time-window detection (X packets in Y seconds), alert via email/Slack.
- Detect SYN floods and port scans too.
- Plot with matplotlib, or push findings to a SIEM.
