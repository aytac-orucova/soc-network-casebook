# 03 - Case report: ICMP echo flood

| | |
|---|---|
| Date | 2026-12-02 (Wireshark capture), 2026-12-03 (command line re-capture used for the script) |
| Analyst | Aytac Orucova |
| Environment | isolated VirtualBox host-only lab, 192.168.56.0/24 |
| Attacker | Kali, 192.168.56.101 |
| Victim and sensor | Ubuntu, 192.168.56.102, capturing on enp0s8 |
| Attack type | ICMP echo request flood (ping flood), denial of service attempt |

## Summary

Kali sent 5,000 ICMP echo requests to Ubuntu as fast as it could. The victim answered every one of them. In the capture the attacker is easy to spot: one source address producing thousands of echo requests within seconds, far above anything else on the network. A short Python script finds the same host from the capture alone.

## How the attack was run

On Ubuntu a capture was started on `enp0s8`. On Kali, as root:

```bash
sudo ping -f -c 5000 192.168.56.102
```

`-f` is flood mode: ping sends the next request as soon as it sees a reply, or at least 100 times per second. Result on the attacker side:

```
5000 packets transmitted, 5000 received, 0% packet loss, time 5013ms
rtt min/avg/max/mdev = 0.197/0.782/13.892/0.493 ms
```

![Flood from Kali](../screenshots/18-ping-flood-kali.png)

Nothing was dropped. In a lab with two idle VMs a flood of this size is not enough to hurt the victim, but it produces exactly the traffic pattern a real flood would, which is what I wanted to study.

## Evidence in Wireshark

**Packet list.** Filtering on `icmp` gives thousands of rows. Requests from 192.168.56.101 and replies from 192.168.56.102 alternate every fraction of a millisecond, and the frame numbers reach past 20,000 in the capture.

![Packet list during the flood](../screenshots/19-wireshark-flood.png)

**Endpoints.** *Statistics, Endpoints, IPv4* shows the two lab hosts far ahead of everything else:

| Address | Packets | Sent | Received |
|---|---|---|---|
| 192.168.56.101 (Kali) | 20,005 | 10,005 | 10,000 |
| 192.168.56.102 (Ubuntu) | 20,003 | 10,002 | 10,001 |
| every other address | 1 to 4 | | |

The totals are about double a single run because this capture contains two floods, which is visible in the graph below.

![Endpoints](../screenshots/20-endpoints-flood.png)

**I/O Graph.** The traffic is flat and close to zero, then jumps in two bursts, one around 25 to 33 seconds and one around 135 to 142 seconds, both running off the top of the 1,500 packets per second axis.

![I/O graph](../screenshots/21-io-graph.png)

## Detection with a script

Counting packets per IP is not enough on its own: the victim also sends thousands of packets, because it answers every request. Counting only echo requests (`icmp.type == 8`) removes the victim from the result and leaves the attacker.

The GUI capture I saved was cut short (see the troubleshooting notes), so I captured the flood again from the command line and ran the script on that file:

```bash
sudo tshark -i enp0s8 -f "icmp" -w /tmp/flood.pcapng -a duration:40
python3 detect_flood.py --pcap /tmp/flood.pcapng --icmp-type 8 --threshold 1000
```

```
=== Packets per source IP (threshold > 1000) ===
[ALERT] 192.168.56.101   packets=5000    peak/sec=666    top_dst=192.168.56.102   proto=ICMP

[!] 1 suspicious IP(s) flagged - possible flood.
```

![Detector output on the flood capture](../screenshots/22-detect-alert.png)

As a control, the same script on the normal capture:

![Detector output on normal traffic](../screenshots/23-detect-normal.png)

Only 5 echo requests from 192.168.56.101, peak 1 per second, no alert.

The threshold of 1,000 was chosen by hand. It is well above anything in the normal capture and well below the flood. In a real network it would have to be tuned per environment, ideally from a baseline.

## Assessment

- Source 192.168.56.101 sent a sustained stream of echo requests at 192.168.56.102, with no other protocols mixed in.
- The rate and volume do not match normal use of ping, which sends one request per second by default.
- In this lab the source is my own machine. In production I would verify the source against asset inventory, check whether it is spoofed, and look at the same time window in firewall and host logs before deciding anything.

## Recommendations

None of these were applied and tested in this lab, they are the next step.

1. **Rate limit ICMP on the victim**, for example with iptables:
   ```bash
   sudo iptables -A INPUT -p icmp --icmp-type echo-request -m limit --limit 10/second --limit-burst 20 -j ACCEPT
   sudo iptables -A INPUT -p icmp --icmp-type echo-request -j DROP
   ```
2. **Filter at the edge.** Block or rate limit ICMP from untrusted networks at the firewall, and let only the types actually needed through.
3. **Alert on rate, not only on counts.** A packets per second rule per source, like the `--rate-threshold` option, reacts faster than a total.
4. **Block the source** at the firewall or through the IPS once it is confirmed hostile, and keep the capture as evidence.
5. **Repeat the attack after the change** and check that the capture now shows most requests unanswered.
