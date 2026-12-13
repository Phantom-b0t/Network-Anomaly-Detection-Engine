
import subprocess
import re
from pathlib import Path

# Project Assembly executable
BASE_DIR = Path(__file__).resolve().parent

EXE = (
    BASE_DIR
    / "src"
    / "assembly"
    / "build"
    / "anomaly_engine.exe"
)

TESTS = [
    ("High Packet Volume", [1200, 50000, 500, 500, 10, 10, 2], 1),
    ("High Byte Volume", [200, 1500000, 100, 100, 0, 10, 2], 2),
    ("High TCP SYN", [200, 50000, 100, 80, 0, 60, 2], 4),
    ("Multiple TCP Ports", [200, 50000, 100, 80, 0, 15, 15], 8),
    ("Combined Anomaly", [1500, 1200000, 700, 750, 10, 55, 15], 15),
    ("Normal Traffic", [150, 41086, 63, 71, 16, 13, 4], 0),
]


def detect_anomaly(values):
    command = [str(EXE)] + [str(v) for v in values]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=10,
        cwd=str(BASE_DIR)
    )

    output = (result.stdout + "\n" + result.stderr).strip()

    if result.returncode != 0:
        raise RuntimeError(output or "Assembly execution failed")

    # Prefer an explicitly labelled mask.
    match = re.search(
        r"(?:anomaly\s*)?mask\s*[:=]\s*(-?\d+)",
        output,
        re.IGNORECASE
    )

    if match:
        return int(match.group(1))

    # Otherwise accept a standalone numeric output line.
    for line in reversed(output.splitlines()):
        match = re.fullmatch(r"\s*(-?\d+)\s*", line)
        if match:
            return int(match.group(1))

    raise RuntimeError("Could not read Assembly output: " + output)


def main():
    print("=" * 65)
    print("       NETWORK ANOMALY DETECTION - QUICK TEST")
    print("=" * 65)

    if not EXE.exists():
        print("\nERROR: Assembly executable not found:")
        print(EXE)
        return

    for name, values, expected in TESTS:
        print(f"\nTest: {name}")

        try:
            actual = detect_anomaly(values)

            status = "ANOMALY DETECTED" if actual != 0 else "NORMAL TRAFFIC"
            passed = actual == expected

            print(f"Result       : {status}")
            print(f"Expected Mask: {expected}")
            print(f"Actual Mask  : {actual}")
            print(f"Test Status  : {'PASS' if passed else 'FAIL'}")

            if actual & 1:
                print("Reason       : High packet volume")

            if actual & 2:
                print("Reason       : High byte volume")

            if actual & 4:
                print("Reason       : High TCP SYN count")

            if actual & 8:
                print("Reason       : Multiple TCP destination ports")

        except Exception as error:
            print("ERROR:", error)

    print("\n" + "=" * 65)
    print("QUICK TEST COMPLETED")
    print("=" * 65)


if __name__ == "__main__":
    main()
