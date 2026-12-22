"""Pair the parent and candidate samples closely in time, changing the order each pass."""
import json
from pathlib import Path
import subprocess as sp
import sys

REPEATS = 5


def sample(build, mode):
    output = sp.check_output([build / "ssh_jump_perf_bench", "--tasks", "100000",
                              "--work", "200", "--rounds", "5"], text=True, timeout=180)
    values = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
    if values["MODE"] != mode:
        raise RuntimeError(f"Expected {mode}, got {values['MODE']}")
    return {key.lower(): float(values[key]) for key in
            ("P50_TPS", "RELAY_RTT_US_P50", "RELAY_RTT_US_P95", "RELAY_RTT_US_P99")}


def paired(work):
    builds = ["parent-std", "current-std", "current-folly", "parent-folly"]
    results = {name: [] for name in builds}
    for i in range(REPEATS):
        for name in (builds if i % 2 == 0 else reversed(builds)):
            result = sample(work / name, name.split("-")[1])
            results[name].append(result)
            print(f"Pair {i+1} {name} {result['p50_tps']:.0f} tasks/s", flush=True)
    for name, samples in results.items():
        (work / f"{name}.json").write_text(json.dumps(samples, allow_nan=False))


if __name__ == "__main__":
    paired(Path(sys.argv[1]))
