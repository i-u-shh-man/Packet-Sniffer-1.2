"""
Helpers to filter packets by protocol for use with Scapy.

You can:
- import these functions into `packet_sniffer.py`, or
- run this file directly to print only selected protocols.
"""

import argparse

from scapy.all import sniff, IP, TCP, UDP, ICMP

from packet_sniffer import format_packet


def make_protocol_filter(protocol: str):
    """
    Return a Python-level filter function (used with sniff(prn=..., lfilter=...)).
    Supported values (case-insensitive):
      - "tcp"
      - "udp"
      - "icmp"
      - "ip"  (any IP packet)
    """
    proto = protocol.lower()

    if proto == "tcp":
        return lambda pkt: TCP in pkt
    if proto == "udp":
        return lambda pkt: UDP in pkt
    if proto == "icmp":
        return lambda pkt: ICMP in pkt
    if proto == "ip":
        return lambda pkt: IP in pkt

    raise ValueError(f"Unsupported protocol: {protocol}")


def _safe_print_callback(pkt):
    """
    Packet callback that won't crash the sniffer if a packet can't be parsed.
    """
    try:
        print(format_packet(pkt))
    except Exception as e:
        print(f"Error parsing packet: {e}")


def sniff_by_protocol(protocol: str, iface=None, count: int = 0):
    """
    Convenience function: sniff packets and only show those matching `protocol`.
    """
    lfilter = make_protocol_filter(protocol)

    print(f"Sniffing {protocol.upper()} packets...")

    # On Windows, you must have Npcap/WinPcap and admin privileges.
    try:
        sniff(
            iface=iface,
            prn=_safe_print_callback,
            count=count if count > 0 else 0,
            lfilter=lfilter,
            store=False,
        )
    except PermissionError:
        print(
            "Permission error: try running this script as Administrator "
            "and ensure Npcap is installed."
        )
    except OSError as e:
        print(f"OS error while sniffing: {e}")
    except KeyboardInterrupt:
        print("\nSniffer stopped by user.")


def main():
    parser = argparse.ArgumentParser(
        description="Filter packets by protocol using Scapy."
    )
    parser.add_argument(
        "-p",
        "--protocol",
        required=True,
        help="Protocol to filter by: tcp, udp, icmp, ip",
    )
    parser.add_argument(
        "-i",
        "--iface",
        help="Interface to sniff on (e.g. Ethernet, Wi-Fi). If omitted, Scapy chooses.",
    )
    parser.add_argument(
        "-c",
        "--count",
        type=int,
        default=0,
        help="Number of packets to capture (0 = infinite until Ctrl+C).",
    )

    args = parser.parse_args()

    try:
        sniff_by_protocol(args.protocol, iface=args.iface, count=args.count)
    except ValueError as e:
        print(e)


if __name__ == "__main__":
    main()

