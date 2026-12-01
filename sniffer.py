#!/usr/bin/env python3
"""Basic Network Sniffer - CodeAlpha Task 1
Use only on networks you own or have permission to monitor."""
import argparse
from datetime import datetime
from scapy.all import sniff, wrpcap, IP, TCP, UDP, Raw
 
PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP"}
captured = []
 
def handle_packet(pkt):
    if IP not in pkt:
        return
    ip = pkt[IP]
    proto = PROTOCOLS.get(ip.proto, str(ip.proto))
    sport = dport = "-"
    if TCP in pkt:
        sport, dport = pkt[TCP].sport, pkt[TCP].dport
    elif UDP in pkt:
        sport, dport = pkt[UDP].sport, pkt[UDP].dport
 
    stamp = datetime.now().strftime("%H:%M:%S")
    print(f"[{stamp}] {proto:<5} {ip.src}:{sport} -> {ip.dst}:{dport}  len={len(pkt)}")
 
    if Raw in pkt:
        data = bytes(pkt[Raw].load)[:48]
        print(f"    payload (first 48 bytes): {data.decode('utf-8', errors='replace')!r}")
    captured.append(pkt)
 
def main():
    ap = argparse.ArgumentParser(description="Basic network sniffer")
    ap.add_argument("-i", "--iface", help="interface (default: auto)")
    ap.add_argument("-c", "--count", type=int, default=50, help="packets to capture")
    ap.add_argument("-f", "--filter", default="", help="BPF filter, e.g. 'tcp port 80'")
    ap.add_argument("-o", "--output", default="capture.pcap", help="pcap output file")
    args = ap.parse_args()
 
    print(f"Sniffing {args.count} packets... (Ctrl+C to stop)")
    try:
        sniff(iface=args.iface, filter=args.filter, prn=handle_packet,
              count=args.count, store=False)
    except KeyboardInterrupt:
        pass
    if captured:
        wrpcap(args.output, captured)
        print(f"Saved {len(captured)} packets to {args.output}")
 
if __name__ == "__main__":
    main()
