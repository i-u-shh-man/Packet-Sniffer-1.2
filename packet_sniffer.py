import argparse
from datetime import datetime

from scapy.all import sniff, IP, TCP, UDP, Raw


def format_packet(pkt) -> str:
    """
    Build a simple, human-readable description of a packet.
    """
    timestamp = datetime.fromtimestamp(pkt.time).strftime("%H:%M:%S")

    src = pkt[IP].src if IP in pkt else "N/A"
    dst = pkt[IP].dst if IP in pkt else "N/A"
    proto = "OTHER"

    if TCP in pkt:
        proto = "TCP"
    elif UDP in pkt:
        proto = "UDP"
    elif IP in pkt:
        proto = f"IP proto={pkt[IP].proto}"

    length = len(pkt)

    summary = f"[{timestamp}] {src} -> {dst} | {proto} | len={length}"

    # Show a small payload preview, if present
    if Raw in pkt:
        raw_bytes = bytes(pkt[Raw])[:32]
        # printable hex preview
        hex_preview = " ".join(f"{b:02x}" for b in raw_bytes)
        summary += f" | payload[0:32]= {hex_preview}"

    return summary


def packet_callback(pkt):
    """
    Callback called by scapy for each captured packet.
    """
    try:
        print(format_packet(pkt))
    except Exception as e:
        # Avoid crashing the sniffer because of a weird packet
        print(f"Error parsing packet: {e}")


def main():
    parser = argparse.ArgumentParser(
        description="Simple packet sniffer using Scapy (Windows compatible)."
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
    parser.add_argument(
        "-f",
        "--filter",
        default="",
        help="BPF filter (e.g. 'tcp', 'udp port 53', 'host 8.8.8.8').",
    )

    args = parser.parse_args()

    print("Starting packet sniffer...")
    print(f"Interface : {args.iface or 'auto'}")
    print(f"Count     : {args.count or 'infinite'}")
    print(f"Filter    : {args.filter or 'none'}")
    print("Press Ctrl+C to stop.\n")

    # On Windows, you must have Npcap/WinPcap and admin privileges.
    try:
        sniff(
            iface=args.iface,
            prn=packet_callback,
            count=args.count if args.count > 0 else 0,
            filter=args.filter if args.filter else None,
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


if __name__ == "__main__":
    main()

