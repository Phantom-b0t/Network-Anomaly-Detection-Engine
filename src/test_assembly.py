
import subprocess

ENGINE = r"src\assembly\build\anomaly_engine.exe"

tests = [
    ("Normal traffic", [150, 41086, 63, 71, 16, 13]),
    ("Suspicious traffic", [1500, 1200000, 700, 750, 10, 55])
]

for name, values in tests:
    result = subprocess.run(
        [ENGINE] + [str(v) for v in values],
        capture_output=True,
        text=True,
        check=True
    )

    mask = int(result.stdout.strip())

    print("\n" + name)
    print("Assembly result:", mask)

    if mask == 0:
        print("Classification: NORMAL")
    else:
        print("Classification: ANOMALY")

        if mask & 1:
            print(" - High packet volume")
        if mask & 2:
            print(" - High byte volume")
        if mask & 4:
            print(" - High TCP SYN count")
