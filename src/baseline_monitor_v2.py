
from scapy.all import sniff, IP, TCP, UDP, ICMP
from collections import defaultdict, Counter
import time

CAPTURE_SECONDS = 300
WINDOW_SECONDS = 10
BURST_THRESHOLD = 500

windows = defaultdict(lambda: {
    "packets": 0,
    "bytes": 0,
    "tcp": 0,
    "udp": 0,
    "icmp": 0,
    "syn": 0,
    "udp_sources": Counter(),
    "udp_destinations": Counter(),
    "tcp_ports": defaultdict(set),
    "syn_sources": Counter()
})

start_time = time.time()


def analyze_packet(packet):
    if IP not in packet:
        return

    elapsed = time.time() - start_time
    window_id = int(elapsed // WINDOW_SECONDS)

    stats = windows[window_id]
    ip = packet[IP]

    stats["packets"] += 1
    stats["bytes"] += len(packet)

    if TCP in packet:
        tcp = packet[TCP]
        stats["tcp"] += 1
        stats["tcp_ports"][ip.src].add(tcp.dport)

        # SYN set, ACK not set
        if (int(tcp.flags) & 0x12) == 0x02:
            stats["syn"] += 1
            stats["syn_sources"][ip.src] += 1

    elif UDP in packet:
        udp = packet[UDP]
        stats["udp"] += 1
        stats["udp_sources"][ip.src] += 1
        stats["udp_destinations"][
            f"{ip.dst}:{udp.dport}"
        ] += 1

    elif ICMP in packet:
        stats["icmp"] += 1


print("=" * 65)
print("NETWORK ANOMALY ENGINE - DETAILED BASELINE")
print("=" * 65)
print(f"Capture duration: {CAPTURE_SECONDS} seconds")
print(f"Window size: {WINDOW_SECONDS} seconds")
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
        f"TCP: {s['tcp']:4} | "
        f"UDP: {s['udp']:4} | "
        f"ICMP: {s['icmp']:3} | "
        f"SYN: {s['syn']:4}"
    )

print("\n" + "=" * 65)
print("HIGH-TRAFFIC WINDOWS: UDP DETAILS")
print("=" * 65)

found_burst = False

for window_id in sorted(windows):
    s = windows[window_id]

    if s["packets"] < BURST_THRESHOLD:
        continue

    found_burst = True
    start = window_id * WINDOW_SECONDS

    print(f"\nWindow: {start}-{start + 10} seconds")
    print(f"Total packets: {s['packets']}")
    print(f"UDP packets: {s['udp']}")

    print("Top UDP source IPs:")
    for ip, count in s["udp_sources"].most_common(5):
        print(f"  {ip:18} {count:6} packets")

    print("Top UDP destinations:")
    for destination, count in s["udp_destinations"].most_common(5):
        print(f"  {destination:25} {count:6} packets")

if not found_burst:
    print("No windows exceeded the burst threshold.")

print("\n" + "=" * 65)
print("TCP PORT AND SYN DETAILS BY WINDOW")
print("=" * 65)

for window_id in sorted(windows):
    s = windows[window_id]

    if not s["tcp_ports"] and not s["syn_sources"]:
        continue

    start = window_id * WINDOW_SECONDS
    print(f"\nWindow: {start}-{start + 10} seconds")

    for ip, ports in sorted(
        s["tcp_ports"].items(),
        key=lambda item: len(item[1]),
        reverse=True
    )[:5]:
        print(
            f"  {ip:18} | "
            f"Distinct TCP destination ports: {len(ports)}"
        )

    for ip, count in s["syn_sources"].most_common(5):
        print(f"  SYN source: {ip:18} | Count: {count}")

print("\nDetailed baseline completed.")
