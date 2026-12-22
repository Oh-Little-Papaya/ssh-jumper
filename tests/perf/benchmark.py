"""Measure one build. Only metrics and metadata leave the temporary SSH lab."""
import argparse
import json
import math
import os
from pathlib import Path
import resource
import statistics
import time

from fixture import fixture, now
from micro import REPEATS, sample


def refresh_window(lab, level):
    # /proc CPU ticks are often 10 ms apart. Time many refresh passes as a
    # single window, including the intervals between individual requests.
    before = lab.stats()
    start = now()
    probes = []
    while len(probes) < 3 or now() - start < 1:
        probes.append(lab.batch(level, level))
    elapsed = now() - start
    last = lab.stats()
    for name in ("server", "agent"):
        key = name + "_cpu_s"
        last[name + "_cpu_pct"] = 100 * (last.pop(key) - before[key]) / elapsed
    return dict(last, samples=level, passes=len(probes), seconds=elapsed,
                ops_s=level * len(probes) / elapsed,
                pass_p95_ms=[p["p95_ms"] for p in probes])


def check_growth(before, after):
    for service in ("server", "agent"):
        for field, limit in (("fds", 8), ("threads", 4), ("rss_mib", 64)):
            key = f"{service}_{field}"
            if after[key] - before[key] > limit:
                raise RuntimeError(f"Excess growth in {key}: {before[key]} -> {after[key]}")


def soak(lab, count, seconds, path):
    """Keep the same processes and authenticated sessions throughout the test."""
    data = os.urandom(1024**2)
    lab.transfer(data)
    first = lab.batch(count, count)
    start = now()
    checks = transfers = 0
    next_transfer = start + 300
    with path.open("w") as stream:
        while True:
            elapsed = now() - start
            row = lab.batch(count, count)
            checks += 1
            if now() >= next_transfer or elapsed >= seconds:
                row.update(lab.transfer(data))
                next_transfer = now() + 300
                transfers += 1
                print(f"{path.stem} held {count} sessions for {elapsed:.1f}s, "
                      f"RSS {row['server_rss_mib']:.1f} MiB, {checks} checks", flush=True)
            row.update(elapsed_s=now() - start)
            stream.write(json.dumps(row) + "\n")
            stream.flush()
            check_growth(first, row)
            if elapsed >= seconds:
                break
            time.sleep(max(0, min(30, start + seconds - now())))
    return {"elapsed_s": now() - start, "checks": checks, "file_roundtrips": transfers,
            "sessions": count, "initial": first, "final": row}


def positive(value):
    result = int(value)
    if result <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--mode", choices=["std", "folly"], required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--levels", type=positive, nargs="+", default=[100, 1000, 10000])
    parser.add_argument("--file-mib", type=positive, default=64)
    parser.add_argument("--seconds", type=positive, default=30)
    parser.add_argument("--soak-only", action="store_true")
    parser.add_argument("--micro-json", type=Path)
    args = parser.parse_args()
    levels = args.levels
    if sorted(set(levels)) != levels or levels[-1] > 10000 or args.file_mib > 1024:
        parser.error("use ascending levels <= 10000 and 1..1024 MiB")
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    required = levels[-1] + 256
    if soft < required:
        if hard != resource.RLIM_INFINITY and hard < required:
            parser.error(f"need at least {required} file descriptors per process")
        resource.setrlimit(resource.RLIMIT_NOFILE, (required, hard))

    args.output.parent.mkdir(parents=True, exist_ok=True)
    build = args.build.resolve()
    config = build / "CMakeCache.txt"
    if config.exists() and "CMAKE_BUILD_TYPE:STRING=Release\n" not in config.read_text():
        parser.error("benchmark requires a Release build")
    if args.micro_json:
        samples = json.loads(args.micro_json.read_text())
    else:
        samples = [sample(build, args.mode) for _ in range(1 if args.soak_only else REPEATS)]
    result = {"mode": args.mode, "levels": levels, "file_mib": args.file_mib,
              "micro": samples, "load": {}, "files": []}
    print(f"{args.mode} median tasks/s: {statistics.median(r['p50_tps'] for r in result['micro']):.0f}",
          flush=True)
    with fixture(build, args.driver.resolve(), levels[-1]) as lab:
        # Fail early if the isolated target cannot authenticate or transfer.
        lab.transfer(os.urandom(4096))
        previous = 0
        for level in levels:
            login = lab.batch(level, level - previous)
            refresh = refresh_window(lab, level)
            if refresh["server_fds"] < level or not math.isfinite(login["p95_ms"]):
                raise RuntimeError("Invalid session measurements")
            result["load"][str(level)] = {"login": login, "refresh": refresh}
            print(f"{args.mode} {level} sessions: login p95 {login['p95_ms']:.2f} ms, "
                  f"refresh {refresh['ops_s']:.0f}/s, RSS {refresh['server_rss_mib']:.1f} MiB",
                  flush=True)
            previous = level
        if not args.soak_only:
            payload = os.urandom(args.file_mib * 2**20)
            for _ in range(3):
                result["files"].append(lab.transfer(payload))
            del payload
        print(f"Holding {levels[-1]} sessions for {args.seconds}s", flush=True)
        result["soak"] = soak(lab, levels[-1], args.seconds, args.output.with_suffix(".jsonl"))
    args.output.write_text(json.dumps(result, indent=2, allow_nan=False) + "\n")


if __name__ == "__main__":
    main()
