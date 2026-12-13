
from scapy.all import sniff, IP, TCP, UDP, ICMP, conf
from collections import defaultdict, Counter
import time

CAPTURE_SECONDS = 300
WINDOW_SECONDS = 10

# Identify the local IP used by the default network route.
local_ip = conf.route.route("0.0.0.0")[1]

windows = defaultdict(lambda: {
    "packets": 0,
    "bytes": 0,
    "TCP": 0,
    "UDP": 0,
    "ICMP": 0,
    "SYN": 0,
    "inbound_syn": 0,
    "outbound_syn": 0,
    "inbound_scan_ports": defaultdict(set),
    "outbound_scan_ports": defaultdict(set),
    "udp_flows": Counter()
})

start_time = time.monotonic()


def analyze_packet(packet):
    if IP not in packet:
        return

    elapsed = time.monotonic() - start_time
    window_id = int(elapsed // WINDOW_SECONDS)

    if window_id >= CAPTURE_SECONDS // WINDOW_SECONDS:
        return

    stats = windows[window_id]
    ip = packet[IP]

    stats["packets"] += 1
    stats["bytes"] += len(packet)

    if TCP in packet:
        tcp = packet[TCP]
        stats["TCP"] += 1

        # Initial SYN: SYN flag set, ACK flag not set.
        initial_syn = (int(tcp.flags) & 0x12) == 0x02

        if initial_syn:
            stats["SYN"] += 1

            if ip.src == local_ip:
                stats["outbound_syn"] += 1
                stats["outbound_scan_ports"][ip.dst].add(
                    int(tcp.dport)
                )

            elif ip.dst == local_ip:
                stats["inbound_syn"] += 1
                stats["inbound_scan_ports"][ip.src].add(
                    int(tcp.dport)
                )

    elif UDP in packet:
        udp = packet[UDP]
        stats["UDP"] += 1

        flow = (
            ip.src,
            ip.dst,
            int(udp.sport),
            int(udp.dport)
        )
        stats["udp_flows"][flow] += 1

    elif ICMP in packet:
        stats["ICMP"] += 1


print("=" * 65)
print("NETWORK ANOMALY ENGINE - DIRECTION-AWARE BASELINE")
print("=" * 65)
print(f"Local IP: {local_ip}")
print(f"Capture duration: {CAPTURE_SECONDS} seconds")
print(f"Window size: {WINDOW_SECONDS} seconds")
print("Capturing real network traffic. Browse normally.\n")

try:
    sniff(
        iface=None,
        prn=analyze_packet,
        timeout=CAPTURE_SECONDS,
        store=False
    )
except KeyboardInterrupt:
    print("\nCapture stopped by user.")

print("\n" + "=" * 65)
print("TRAFFIC WINDOWS")
print("=" * 65)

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
        f"SYN: {s['SYN']:3} | "
        f"In: {s['inbound_syn']:3} | "
        f"Out: {s['outbound_syn']:3}"
    )

print("\n" + "=" * 65)
print("INBOUND PORT-SCAN INVESTIGATION")
print("Remote source -> multiple ports on this laptop")
print("=" * 65)

for window_id in sorted(windows):
    s = windows[window_id]

    for source, ports in s["inbound_scan_ports"].items():
        if len(ports) >= 2:
            print(
                f"{window_id * 10:3}-{window_id * 10 + 10:3}s | "
                f"Source: {source:18} | "
                f"Distinct local ports: {len(ports):3} | "
                f"Ports: {sorted(ports)}"
            )

print("\n" + "=" * 65)
print("OUTBOUND PORT-SCAN INVESTIGATION")
print("This laptop -> multiple ports on one remote destination")
print("=" * 65)

for window_id in sorted(windows):
    s = windows[window_id]

    for destination, ports in s["outbound_scan_ports"].items():
        if len(ports) >= 2:
            print(
                f"{window_id * 10:3}-{window_id * 10 + 10:3}s | "
                f"Destination: {destination:18} | "
                f"Distinct remote ports: {len(ports):3} | "
                f"Ports: {sorted(ports)}"
            )

print("\n" + "=" * 65)
print("TOP UDP FLOWS IN HIGH-TRAFFIC WINDOWS")
print("=" * 65)

for window_id in sorted(windows):
    s = windows[window_id]

    if s["packets"] >= 500:
        print(
            f"\nWindow: {window_id * 10}-{window_id * 10 + 10}s"
        )

        for flow, count in s["udp_flows"].most_common(5):
            src, dst, sport, dport = flow
            print(
                f"{src}:{sport} -> {dst}:{dport} "
                f"| Packets: {count}"
            )

print("\nDirection-aware baseline completed.")
