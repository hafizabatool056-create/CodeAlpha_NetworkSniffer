# CodeAlpha Task 1: Basic Network Sniffer

Python packet sniffer built with Scapy as part of the **CodeAlpha Cyber Security Internship**.
It captures live packets, prints source/destination IP, protocol, ports and the first 48 bytes of payload, and saves the capture to a `.pcap` file that opens in Wireshark.

> Use only on networks you own or have permission to monitor.

## Features
- Decodes IP, TCP, UDP and ICMP packets
- Shows timestamp, protocol, src:port -> dst:port, packet length and payload preview
- Optional interface (`-i`), packet count (`-c`), BPF filter (`-f`) and output file (`-o`)
- Saves packets to `capture.pcap` for Wireshark analysis

## Setup
```bash
pip install scapy        # on Kali: sudo apt install python3-scapy
```
On Windows also install Npcap.

## Usage
```bash
sudo python3 sniffer.py -c 20
sudo python3 sniffer.py -c 50 -f "tcp port 80" -o web.pcap
```
Generate traffic in another terminal, for example `ping 8.8.8.8`.

## My test run
- Environment: Kali Linux (VMware), interface eth0, IP 192.168.177.128
- 7 packets saved: 6 ICMP (3 echo requests, 3 replies) and 1 UDP (NTP, port 123)
- Ping result: 4 sent, 4 received, 0% loss, average 43.25 ms
- The same 7 packets open in Wireshark with Ethernet II, IPv4 and ICMP layers

## Screenshots
| | |
|---|---|
| Interface and IP | `screenshots/01_ip_a_eth0.png` |
| Scapy installed | `screenshots/02_scapy_installed.png` |
| Sniffer output while pinging | `screenshots/03_sniffer_output_with_ping.png` |
| capture.pcap in Wireshark | `screenshots/04_wireshark_capture_pcap.png` |

## Learning outcome
Even simple traffic like ping has clear layers (Ethernet, IP, ICMP). Plain protocols expose their content; encrypted ones such as HTTPS do not.

Author: Maryam Batool | Intern ID: CA/DF1/432491
