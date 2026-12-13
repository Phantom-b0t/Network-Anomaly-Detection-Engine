
from scapy.all import sniff, IP, TCP, UDP, ICMP
from datetime import datetime

print("=" * 60)
print("REAL-TIME WI-FI PACKET CAPTURE TEST")
print("=" * 60)

def analyze_packet(packet):

    timestamp = datetime.now().strftime("%H:%M:%S")

    if IP not in packet:
        return

    source = packet[IP].src
    destination = packet[IP].dst
    size = len(packet)

    protocol = "OTHER"

    if TCP in packet:
        protocol = "TCP"
    elif UDP in packet:
        protocol = "UDP"
    elif ICMP in packet:
        protocol = "ICMP"

    print(
        f"[{timestamp}] "
        f"{protocol:5} | "
        f"{source:15} -> {destination:15} | "
        f"Size: {size} bytes"
    )

print("\nStarting capture for 30 seconds...")
print("Generate normal traffic by browsing websites.")
print("Press Ctrl+C to stop early.\n")

try:
    sniff(
        iface=None,  # Default capture interface; replace after interface verification
        prn=analyze_packet,
        timeout=30,
        store=False
    )

    print("\nCapture completed.")

except KeyboardInterrupt:
    print("\nCapture stopped by user.")

except Exception as error:
    print("\nCapture error:", error)
