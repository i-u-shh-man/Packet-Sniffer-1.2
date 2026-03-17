Packet-Sniffer-1.2
===================

Simple Windows packet sniffer written in Python using Scapy.

### Requirements

- **Python**: 3.8+ (64-bit recommended)
- **Npcap**: install from the official site (select "WinPcap API-compatible mode")
- **Administrator privileges** to sniff on most interfaces

### Install dependencies

From this folder:

```bash
pip install -r requirements.txt
```

If you have multiple Python versions, you may need `py -3 -m pip install -r requirements.txt`.

### Usage

Basic sniff on the default interface (until you press Ctrl+C):

```bash
python packet_sniffer.py
```

Sniff only TCP packets:

```bash
python packet_sniffer.py -f "tcp"
```

Sniff a limited number of packets (e.g. 50):

```bash
python packet_sniffer.py -c 50
```

Specify an interface by name (example, adjust to your system):

```bash
python packet_sniffer.py -i "Ethernet"
```

You should see lines like:

```text
[12:34:56] 192.168.1.10 -> 142.250.185.132 | TCP | len=74 | payload[0:32]= 16 03 01 ...
```

Press **Ctrl+C** to stop the sniffer.
