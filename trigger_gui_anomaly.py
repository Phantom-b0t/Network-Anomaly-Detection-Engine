
import json
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LOG_DIR = ROOT / "logs"

REQUEST_FILE = LOG_DIR / "gui_test_request.json"
TEMP_FILE = LOG_DIR / "gui_test_request.tmp"

LOG_DIR.mkdir(exist_ok=True)

tests = [
    "High Packet Volume",
    "High Byte Volume",
    "High TCP SYN",
    "Multiple TCP Ports",
    "Normal Traffic",
]

print("NETWORK ANOMALY ENGINE - GUI TEST")
print("Make sure dashboard.py is already running.")

input("Press ENTER to start tests...")

for test in tests:

    with TEMP_FILE.open("w", encoding="utf-8") as file:
        json.dump({"test": test}, file)

    TEMP_FILE.replace(REQUEST_FILE)

    print("Sent to GUI:", test)
    time.sleep(4)

print("All tests sent. Check the GUI results.")
