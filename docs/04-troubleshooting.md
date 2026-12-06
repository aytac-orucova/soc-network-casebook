# 04 - Troubleshooting notes

Problems I ran into while building this, and what fixed them. Most of the time went here, so it seemed worth writing down.

## Ubuntu 26.04 would not boot in VirtualBox

The installer sat on a dark screen, then printed `rcu: INFO: rcu_preempt self-detected stall on CPU`. After that it printed `vmwgfx seems to be running on an unsupported hypervisor`.

The RCU stall means the guest was starved of CPU time, which happened with both VMs running at once on a laptop. The vmwgfx error comes from the VMware graphics driver trying to use VirtualBox's VMSVGA adapter.

What worked: shut down Kali so only one VM runs, set the Graphics Controller to **VBoxSVGA** and Video Memory to 128 MB, and leave 3D acceleration off. The installer then started normally. It still took close to an hour to finish, mostly the security updates it downloads at the end.

## Pasted commands failed in the Kali terminal

Pasting into the Kali terminal (zsh) added `^[[200~` in front of the command and a `~` at the end, giving `zsh: bad pattern` and `permission denied: /dev/null~`. That is bracketed paste mode. Turning it off for the session:

```bash
unset zle_bracketed_paste
```

## Wireshark: no permission to capture

Wireshark started but said I had no permission to capture on local interfaces. I started it with `sudo wireshark`, which works, but everything it saves is owned by root.

## `sudo su` changed what `~` means

After `sudo su`, `~` pointed to `/root`, so the script looked for `/root/Documents/flood.pcapng` and reported that the file did not exist. Using the full path (`/home/<user>/Documents/...`) and not switching to root fixed it.

## tshark could not read my capture: AppArmor

With correct ownership and `644` permissions, tshark still printed `You don't have permission to read the file`. The kernel log showed why:

```
apparmor="DENIED" operation="open" class="file" profile="tshark" name="/home/<user>/Documents/flood.pcapng"
```

Ubuntu's AppArmor profile for tshark does not allow it to open files in the home directory. Running the script with `sudo` did not help either, most likely because tshark drops privileges when started as root and the profile still applies.

The workaround is to let another process open the file and stream it to tshark:

```bash
cat flood.pcapng | tshark -r - -T fields ...
```

`detect_flood.py` now does this itself: Python opens the file and passes it to `tshark -r -` over stdin, so `--pcap` works without any change to the AppArmor profile.

## The capture saved from the Wireshark GUI was cut short

The saved `flood.pcapng` was only 12 KB, while 20,000 packets should be about 2 MB, and tshark reported `The standard input appears to have been cut short in the middle of a packet`. I never found out exactly why, probably the file was saved while the capture was still being written. I re-captured from the command line, which is more predictable:

```bash
sudo tshark -i enp0s8 -f "icmp" -w /tmp/flood.pcapng -a duration:40
sudo chmod 644 /tmp/flood.pcapng
ls -lh /tmp/flood.pcapng      # check the size before analysing
```

Lesson: check the file size before trusting a capture.

## The protocol column came out empty

The script printed `proto=` with nothing after it. The TShark column field is `_ws.col.protocol` in current versions and `_ws.col.Protocol` in older ones, and the wrong spelling silently returns empty values. The script now tries the new name and falls back to the old one.

## Copy and paste between Windows and the VM did not work

Shared clipboard needs the VirtualBox guest tools, and I mistyped the package name at first (`virtualbox-gues-utils`). In the end I connected to Ubuntu from the Windows terminal over SSH, which made pasting commands trivial.
