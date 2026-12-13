
import json
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LOG_DIR = ROOT / "logs"

REQUEST_FILE = LOG_DIR / "gui_test_request.json"
ACK_FILE = LOG_DIR / "gui_test_ack.json"
TEMP_FILE = LOG_DIR / "gui_test_request.tmp"

LOG_DIR.mkdir(exist_ok=True)

tests = [
    "High Packet Volume",
    "High Byte Volume",
    "High TCP SYN",
    "Multiple TCP Ports",
    "Normal Traffic",
]

print("=" * 55)
print("NETWORK ANOMALY ENGINE - GUI ANOMALY TEST")
print("=" * 55)

print("\nIMPORTANT: Start the updated dashboard.py first.")
input("Press ENTER when the GUI is running...")

for test in tests:

    request_id = str(uuid.uuid4())

    # Remove old acknowledgement
    ACK_FILE.unlink(missing_ok=True)

    request = {
        "id": request_id,
        "test": test
    }

    # Write request safely
    with TEMP_FILE.open("w", encoding="utf-8") as f:
        json.dump(request, f)

    TEMP_FILE.replace(REQUEST_FILE)

    print(f"\nSending: {test}")

    # Wait for dashboard acknowledgement
    acknowledged = False

    for _ in range(100):

        if ACK_FILE.exists():

            try:
                with ACK_FILE.open("r", encoding="utf-8") as f:
                    response = json.load(f)

                if response.get("id") == request_id:

                    if response.get("status") == "received":
                        print(f"GUI RECEIVED: {test}")
                    else:
                        print("GUI ERROR:", response)

                    acknowledged = True
                    break

            except (json.JSONDecodeError, OSError):
                pass

        time.sleep(0.2)

    if not acknowledged:
        print("ERROR: GUI did not acknowledge this test.")
        print("Check dashboard.py and its request receiver.")
        break

    time.sleep(2)

print("\nTest sequence finished.")
input("Press ENTER to exit...")
