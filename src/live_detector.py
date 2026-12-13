
from scapy.all import sniff, IP, TCP, UDP, ICMP
import subprocess
import time
import csv
import os
from datetime import datetime

# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

ENGINE = r"src\assembly\build\anomaly_engine.exe"

WINDOW_SECONDS = 10
TOTAL_DURATION = 300

LOG_FILE = "logs/live_detection.csv"

# --------------------------------------------------
# TRAFFIC STATISTICS
# --------------------------------------------------

def reset_stats():
    return {
        "packets": 0,
        "bytes": 0,
        "tcp": 0,
        "udp": 0,
        "icmp": 0,
        "syn": 0,
        "unique_ports": set()
    }


stats = reset_stats()


# --------------------------------------------------
# PACKET CAPTURE
# --------------------------------------------------

def process_packet(packet):

    if IP not in packet:
        return

    stats["packets"] += 1
    stats["bytes"] += len(packet)

    if TCP in packet:

        stats["tcp"] += 1

        flags = int(packet[TCP].flags)

        # Initial TCP SYN packet (SYN=1, ACK=0)
        if (flags & 0x12) == 0x02:

            stats["syn"] += 1

            # Track unique TCP destination ports
            stats["unique_ports"].add(
                int(packet[TCP].dport)
            )

    elif UDP in packet:

        stats["udp"] += 1

    elif ICMP in packet:

        stats["icmp"] += 1


# --------------------------------------------------
# ASSEMBLY ENGINE INTEGRATION
# --------------------------------------------------

def classify_traffic(traffic):

    values = [
        str(traffic["packets"]),
        str(traffic["bytes"]),
        str(traffic["tcp"]),
        str(traffic["udp"]),
        str(traffic["icmp"]),
        str(traffic["syn"]),
        str(len(traffic["unique_ports"]))
    ]

    result = subprocess.run(
        [ENGINE] + values,
        capture_output=True,
        text=True,
        check=True
    )

    return int(result.stdout.strip())


# --------------------------------------------------
# CSV INITIALIZATION
# --------------------------------------------------

def initialize_csv():

    os.makedirs("logs", exist_ok=True)

    with open(LOG_FILE, "w", newline="") as file:

        writer = csv.writer(file)

        writer.writerow([
            "Timestamp",
            "Window",
            "Packets",
            "Bytes",
            "TCP",
            "UDP",
            "ICMP",
            "SYN",
            "Unique_Destination_Ports",
            "Assembly_Bitmask",
            "Classification"
        ])


# --------------------------------------------------
# SAVE DETECTION RESULTS
# --------------------------------------------------

def save_to_csv(window_number, traffic, result, classification):

    with open(LOG_FILE, "a", newline="") as file:

        writer = csv.writer(file)

        writer.writerow([
            datetime.now().isoformat(timespec="seconds"),
            window_number,
            traffic["packets"],
            traffic["bytes"],
            traffic["tcp"],
            traffic["udp"],
            traffic["icmp"],
            traffic["syn"],
            len(traffic["unique_ports"]),
            result,
            classification
        ])


# --------------------------------------------------
# ALERT DISPLAY
# --------------------------------------------------

def display_alerts(result):

    if result == 0:

        print("Classification: NORMAL")

    else:

        print("Classification: ANOMALY")

        if result & 1:
            print("Alert: High packet volume")

        if result & 2:
            print("Alert: High byte volume")

        if result & 4:
            print("Alert: High TCP SYN count")

        if result & 8:
            print("Alert: Possible Port Scan Behavior")


# --------------------------------------------------
# MAIN DETECTION ENGINE
# --------------------------------------------------

def main():

    print("=" * 65)
    print("NETWORK ANOMALY DETECTION ENGINE")
    print("REAL-TIME WIFI TRAFFIC MONITOR")
    print("=" * 65)

    print("Capture duration:", TOTAL_DURATION, "seconds")
    print("Window size:", WINDOW_SECONDS, "seconds")
    print("Detection engine: NASM x86-64 Assembly")
    print("Detection rules: 4")
    print("Logging:", LOG_FILE)

    # Check Assembly executable
    if not os.path.isfile(ENGINE):

        print("\nERROR: Assembly executable not found!")
        print("Expected location:", ENGINE)
        return

    initialize_csv()

    print("\nStarting real-time packet capture...")
    print("Generate normal network activity during capture.")
    print("Press CTRL+C to stop.\n")

    start_time = time.time()
    window_number = 0

    try:

        while time.time() - start_time < TOTAL_DURATION:

            window_number += 1

            # Reset statistics for new window
            stats.clear()
            stats.update(reset_stats())

            # Capture actual network traffic
            sniff(
                timeout=WINDOW_SECONDS,
                store=False,
                prn=process_packet
            )

            # Execute Assembly detection engine
            result = classify_traffic(stats)

            classification = (
                "NORMAL" if result == 0 else "ANOMALY"
            )

            # Save results
            save_to_csv(
                window_number,
                stats,
                result,
                classification
            )

            # Display results
            print("-" * 65)
            print("WINDOW", window_number)

            print(
                f"Packets: {stats['packets']} | "
                f"Bytes: {stats['bytes']}"
            )

            print(
                f"TCP: {stats['tcp']} | "
                f"UDP: {stats['udp']} | "
                f"ICMP: {stats['icmp']} | "
                f"Initial SYN: {stats['syn']}"
            )

            print(
                "Unique TCP Destination Ports:",
                len(stats["unique_ports"])
            )

            print("Assembly Bitmask:", result)

            display_alerts(result)

            print()

    except KeyboardInterrupt:

        print("\nCapture stopped by user.")

    except Exception as error:

        print("\nERROR:", error)

    finally:

        elapsed = time.time() - start_time

        print("=" * 65)
        print("DETECTION SESSION FINISHED")
        print("=" * 65)

        print("Total windows processed:", window_number)
        print("Elapsed time:", round(elapsed, 2), "seconds")
        print("CSV log saved at:", LOG_FILE)


# --------------------------------------------------
# PROGRAM ENTRY POINT
# --------------------------------------------------

if __name__ == "__main__":
    main()
