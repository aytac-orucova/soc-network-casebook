# 02 - Wireshark basics: normal traffic first

Before looking at an attack I wanted to know what ordinary traffic looks like, otherwise there is nothing to compare against.

## Capturing from the command line

On Kali, a 60 second capture while generating dummy traffic:

```bash
tshark -i eth0 -w ~/test.pcapng -a duration:60
```

`-i` picks the interface, `-w` writes the packets to a file, `-a duration:60` stops after 60 seconds.

![tshark capturing on Kali](../screenshots/08-kali-tshark-capture.png)

While that ran I sent a few pings to 8.8.8.8, a DNS lookup and two HTTP requests from a second terminal:

![Dummy traffic from Kali](../screenshots/09-kali-dummy-traffic.png)

Reading the file back with `tshark -r ~/test.pcapng | head` shows the ICMP echo requests and replies:

![Reading the capture back](../screenshots/10-kali-pcap-verify.png)

## Traffic between the two VMs

On Ubuntu I started a throwaway web server and captured on `enp0s8` in Wireshark:

```bash
cd ~ && python3 -m http.server 8000
```

From Kali I then ran:

```bash
ping -c 5 192.168.56.102
curl http://192.168.56.102:8000
curl http://192.168.56.102:8000
nmap -p 8000 192.168.56.102
```

All five pings were answered, and curl got the directory listing back:

![Traffic from Kali to Ubuntu](../screenshots/11-kali-traffic-to-ubuntu.png)

The server log confirms both requests arrived:

![HTTP server log](../screenshots/12-http-server-log.png)

Note that `http.server` publishes the whole directory it is started in, which here was my home folder. That is fine inside an isolated lab and a bad idea anywhere else.

## Reading the capture

![Live capture](../screenshots/13-wireshark-live-capture.png)

Things worth noticing in that capture:

- **ARP (frames 50 and 51).** Kali asks who has 192.168.56.102, and Ubuntu answers with its MAC address.
- **SYN, SYN/ACK, RST (frames 52 to 54).** This is the nmap scan. Nmap sends a SYN to port 8000, the server answers SYN/ACK because the port is open, and nmap replies with a RST instead of finishing the handshake. A half-open scan looks exactly like this, and it is a typical port scan trace in a SOC.
- **mDNS, DHCP, ICMPv6 router solicitation.** Background chatter from VirtualBox and the operating systems, unrelated to my test.

## Display filters I used

Display filters are typed in the bar above the packet list and applied after the capture.

| Goal | Filter |
|---|---|
| ICMP only | `icmp` |
| Echo requests / replies | `icmp.type == 8` / `icmp.type == 0` |
| One host | `ip.addr == 192.168.56.101` |
| Only traffic from a host | `ip.src == 192.168.56.101` |
| HTTP | `http` |
| A port | `tcp.port == 8000` |
| One TCP conversation | `tcp.stream eq 1` |
| SYN packets (scan or SYN flood hint) | `tcp.flags.syn == 1 && tcp.flags.ack == 0` |
| Resets | `tcp.flags.reset == 1` |
| Hide the noise | `!(arp \|\| mdns \|\| icmpv6)` |
| Text inside packets | `frame contains "GET"` |

Capture filters are a different, older syntax applied before capturing, for example `host 192.168.56.101`, `icmp` or `port 8000`. They reduce what gets written to disk, whereas display filters only hide packets.

![icmp filter: five requests and five replies](../screenshots/14-wireshark-icmp-filter.png)
![http filter: two GET requests and two 200 responses](../screenshots/15-wireshark-http-filter.png)

## Following a TCP stream

Right click an HTTP packet, then *Follow, TCP Stream*. Wireshark stitches the packets of that conversation back together and shows the request and the response as text:

![TCP stream](../screenshots/16-tcp-stream.png)

The request is a plain `GET /` from curl 8.21.0, the answer is `HTTP/1.0 200 OK` from `SimpleHTTP/0.6 Python/3.14.4`, followed by the directory listing. Everything is readable because HTTP is not encrypted, which is the reason credentials sent over plain HTTP are such an easy find in a capture.

## Statistics

*Statistics, Conversations* lists which pairs of hosts talked and how much. In the normal capture the two VMs exchanged 36 packets (about 5 kB), and the DHCP server exchanged 6 with Ubuntu. That is the baseline for the flood.

![Conversations in the normal capture](../screenshots/17-conversations-normal.png)
