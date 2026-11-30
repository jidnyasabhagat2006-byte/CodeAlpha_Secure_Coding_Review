"""
CodeAlpha Internship - Task 1: Basic Network Sniffer
Captures live network packets using Scapy and displays useful details.

Run:
    pip install scapy
    sudo python network_sniffer.py
Optional:
    sudo python network_sniffer.py -i wlan0 -c 20
"""

import argparse
from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw

def get_protocol(packet):
    if packet.haslayer(TCP):
        return "TCP"
    if packet.haslayer(UDP):
        return "UDP"
    if packet.haslayer(ICMP):
        return "ICMP"
    return "Other"

def show_packet(packet):
    if packet.haslayer(IP):
        source = packet[IP].src
        destination = packet[IP].dst
        protocol = get_protocol(packet)

        print("\\n" + "=" * 55)
        print("        NETWORK PACKET CAPTURED")
        print("=" * 55)
        print(f"Source IP      : {source}")
        print(f"Destination IP : {destination}")
        print(f"Protocol       : {protocol}")

        if packet.haslayer(TCP):
            print(f"Source Port    : {packet[TCP].sport}")
            print(f"Destination Port: {packet[TCP].dport}")
        elif packet.haslayer(UDP):
            print(f"Source Port    : {packet[UDP].sport}")
            print(f"Destination Port: {packet[UDP].dport}")

        if packet.haslayer(Raw):
            payload = bytes(packet[Raw].load)
            print(f"Payload        : {payload[:40]!r}")
        else:
            print("Payload        : No application payload")

def main():
    parser = argparse.ArgumentParser(description="Basic Network Sniffer")
    parser.add_argument("-i", "--interface", help="Network interface (optional)")
    parser.add_argument("-c", "--count", type=int, default=0,
                        help="Number of packets to capture; 0 means unlimited")
    args = parser.parse_args()

    print("CodeAlpha - Task 1: Basic Network Sniffer")
    print("Starting packet capture... Press Ctrl+C to stop.")
    try:
        sniff(iface=args.interface, prn=show_packet,
              store=False, count=args.count, filter="ip")
    except PermissionError:
        print("Permission denied. Run the program with administrator/root privileges.")
    except OSError as error:
        print(f"Capture error: {error}")
    except KeyboardInterrupt:
        print("\\nPacket capture stopped.")

if __name__ == "__main__":
    main()
