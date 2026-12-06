# 01 - Lab setup

## Virtual machines

| VM | Image | Resources |
|---|---|---|
| Kali | prebuilt VirtualBox image, Kali 2026.3 | 2 GB RAM, 2 CPUs, 80 GB disk |
| Ubuntu | Ubuntu 26.04.1 LTS desktop ISO | 4 GB RAM, 25 GB disk |

Kali was imported by opening the `.vbox` file from the prebuilt image. Ubuntu was installed from the ISO with a normal installation.

![Kali imported into VirtualBox](../screenshots/01-virtualbox-kali-vm.png)

## Networking

Each VM has two adapters:

- **Adapter 1: NAT.** Gives the VM internet access for `apt` and for the dummy traffic.
- **Adapter 2: Host-only.** A private network shared by the two VMs and the host. All attack and capture traffic stays on it.

Adapter 2 is not enabled by default. In the VM settings I switched to Expert mode, opened the Adapter 2 tab, ticked *Enable Network Adapter* and chose *Host-only Adapter*.

![Adapter 2 set to host-only on Kali](../screenshots/02-kali-host-only-adapter.png)

Resulting addresses:

| VM | NAT interface | Lab interface |
|---|---|---|
| Kali | eth0, 10.0.2.15 | eth1, 192.168.56.101 |
| Ubuntu | enp0s3, 10.0.2.15 | enp0s8, 192.168.56.102 |

Both NAT interfaces get 10.0.2.15 because each VM has its own private NAT. The lab traffic uses the 192.168.56.0/24 addresses. They come from the VirtualBox DHCP server, so they can change after a reboot and are worth checking with `ip a`.

![Kali interfaces](../screenshots/03-kali-ip-a.png)
![Ubuntu interfaces](../screenshots/04-ubuntu-ip-a.png)

## Connectivity check

From Kali to Ubuntu over the lab network:

```bash
ping -c 4 192.168.56.102
```

4 packets sent, 4 received, 0% loss, average round trip 1.4 ms.

![Ping from Kali to Ubuntu](../screenshots/05-ping-kali-to-ubuntu.png)

## Installing Wireshark on Ubuntu

```bash
sudo apt update
sudo apt install -y wireshark tshark
```

When the installer asks whether non-superusers may capture packets, answer Yes. Wireshark is then started from the terminal. The interface list shows `enp0s8`, which is the one that carries the lab traffic.

![Installing Wireshark and tshark](../screenshots/06-wireshark-install-ubuntu.png)
![Wireshark interface list](../screenshots/07-wireshark-interfaces.png)

Kali already ships with tshark. Checking the tools there:

```bash
tshark --version     # 4.6.6
python3 --version    # 3.14.7
which ping hping3
```

## Working from Windows over SSH

The VirtualBox shared clipboard did not work for me, so I pasted commands over SSH from the Windows terminal instead:

```bash
# on Ubuntu, once
sudo apt install -y openssh-server

# on Windows
ssh <user>@192.168.56.102
```
