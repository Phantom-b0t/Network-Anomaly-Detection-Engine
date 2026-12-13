
from scapy.all import sniff, IP, TCP, UDP, ICMP
from collections import defaultdict
import time

CAPTURE_SECONDS = 300
WINDOW_SECONDS = 10

windows = defaultdict(lambda: {
    "packets": 0,
    "bytes": 0,
    "TCP": 0,
    "UDP": 0,
    "ICMP": 0,
    "SYN": 0,
    "ports_by_source": defaultdict(set)
})

start_time = time.time()


def analyze_packet(packet):
    if IP not in packet:
        return

    elapsed = time.time() - start_time
    window_id = int(elapsed // WINDOW_SECONDS)

    stats = windows[window_id]
    stats["packets"] += 1
    stats["bytes"] += len(packet)

    ip = packet[IP]

    if TCP in packet:
        tcp = packet[TCP]
        stats["TCP"] += 1
        stats["ports_by_source"][ip.src].add(tcp.dport)

        # SYN set, ACK not set: initial SYN candidate
        if (int(tcp.flags) & 0x12) == 0x02:
            stats["SYN"] += 1

    elif UDP in packet:
        stats["UDP"] += 1

    elif ICMP in packet:
        stats["ICMP"] += 1


print("=" * 60)
print("NETWORK ANOMALY ENGINE - 10 SECOND BASELINE")
print("=" * 60)
print(f"Capture duration: {CAPTURE_SECONDS} seconds")
print("Window size: 10 seconds")
print("Capturing real Wi-Fi traffic. Browse normally.\n")

try:
    sniff(
        iface=None,
        prn=analyze_packet,
        timeout=CAPTURE_SECONDS,
        store=False
    )
except KeyboardInterrupt:
    print("\nCapture stopped by user.")

print("\n" + "=" * 60)
print("10-SECOND TRAFFIC WINDOWS")
print("=" * 60)

for window_id in sorted(windows):
    s = windows[window_id]
    start = window_id * WINDOW_SECONDS
    end = start + WINDOW_SECONDS

    print(
        f"{start:3}-{end:3}s | "
        f"Packets: {s['packets']:5} | "
        f"Bytes: {s['bytes']:9} | "
        f"TCP: {s['TCP']:4} | "
        f"UDP: {s['UDP']:4} | "
        f"ICMP: {s['ICMP']:3} | "
        f"SYN: {s['SYN']:4}"
    )

print("\n" + "=" * 60)
print("SOURCES CONTACTING MULTIPLE TCP DESTINATION PORTS")
print("=" * 60)

source_ports = defaultdict(set)

for s in windows.values():
    for source_ip, ports in s["ports_by_source"].items():
        source_ports[source_ip].update(ports)

for source_ip, ports in sorted(
    source_ports.items(),
    key=lambda item: len(item[1]),
    reverse=True
)[:15]:
    print(
        f"{source_ip:18} | "
        f"Distinct destination ports: {len(ports):4}"
    )

print("\nBaseline collection completed.")
