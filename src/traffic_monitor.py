
from scapy.all import sniff, IP, TCP, UDP, ICMP
from collections import Counter
from datetime import datetime
import time

total_packets = 0
total_bytes = 0

protocols = Counter()
source_ips = Counter()
destination_ports = Counter()
syn_sources = Counter()

start_time = time.time()

def analyze_packet(packet):
    global total_packets, total_bytes

    if IP not in packet:
        return

    total_packets += 1
    total_bytes += len(packet)

    ip = packet[IP]
    source_ips[ip.src] += 1

    if TCP in packet:
        protocols["TCP"] += 1

        tcp = packet[TCP]
        destination_ports[tcp.dport] += 1

        if tcp.flags & 0x02:
            syn_sources[ip.src] += 1

    elif UDP in packet:
        protocols["UDP"] += 1

    elif ICMP in packet:
        protocols["ICMP"] += 1

    else:
        protocols["OTHER"] += 1


print("=" * 55)
print("NETWORK ANOMALY ENGINE - TRAFFIC MONITOR")
print("=" * 55)
print("Capturing real network traffic for 30 seconds...")
print("Browse normally while capture is running.\n")

try:
    sniff(
        iface=None,
        prn=analyze_packet,
        timeout=300,
        store=False
    )
except KeyboardInterrupt:
    print("\nCapture stopped by user.")

elapsed = max(time.time() - start_time, 0.001)

print("\n" + "=" * 55)
print("TRAFFIC ANALYSIS SUMMARY")
print("=" * 55)

print(f"Capture duration : {elapsed:.2f} seconds")
print(f"Total packets    : {total_packets}")
print(f"Total bytes      : {total_bytes}")
print(f"Packets/second   : {total_packets / elapsed:.2f}")
print(f"Bytes/second     : {total_bytes / elapsed:.2f}")

print("\nProtocol distribution:")
for protocol, count in protocols.most_common():
    print(f"{protocol:10}: {count}")

print("\nTop source IP addresses:")
for ip, count in source_ips.most_common(10):
    print(f"{ip:18}: {count} packets")

print("\nTop TCP destination ports:")
for port, count in destination_ports.most_common(10):
    print(f"Port {port:5}: {count} packets")

print("\nTCP SYN packets by source:")
for ip, count in syn_sources.most_common(10):
    print(f"{ip:18}: {count} SYN packets")

print("\nAnalysis completed.")
