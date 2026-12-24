"""Produce a paired Release report. Compare Folly with the first parent."""
import argparse
import json
import math
from pathlib import Path
from statistics import median
import sys

from micro import REPEATS


def metrics(data):
    """Map label to (measurement, allowed fractional change). Negative = higher is better."""
    values = {}

    def add(key, value, limit=None):
        if not math.isfinite(value) or value < 0 or (limit is not None and value == 0):
            raise ValueError(f"Invalid measurement for {key}: {value}")
        values[key] = (value, limit)

    def middle(rows, key, count=3):
        if len(rows) != count or any(not math.isfinite(r[key]) or r[key] <= 0 for r in rows):
            raise ValueError(f"Expected {count} valid samples for {key}")
        return median(r[key] for r in rows)

    add("任务吞吐量 (tasks/s)", middle(data["micro"], "p50_tps", REPEATS), -0.35)
    for p in (50, 95, 99):
        add(f"本机中继 RTT P{p} (µs)", middle(data["micro"], f"relay_rtt_us_p{p}", REPEATS),
            0.60 if p == 95 else None)
    for name, label in (("upload", "上传"), ("download", "下载")):
        add(f"{label} (MiB/s)", middle(data["files"], name + "_mib_s"), -0.35)
        add(f"{label}前目标 SSH 就绪 (ms)", middle(data["files"], name + "_ready_ms"), 0.60)
    for n in data["levels"]:
        stage = data["load"][str(n)]
        login, refresh = stage["login"], stage["refresh"]
        big = n == data["levels"][-1]
        if refresh["samples"] != n or refresh["seconds"] < 1 or refresh["passes"] < 3:
            raise ValueError(f"Missing live sessions at {n}")
        add(f"{n} 新增登录/s", login["ops_s"], -0.35 if big else None)
        for p in (50, 95, 99):
            add(f"{n} 登录 P{p} (ms)", login[f"p{p}_ms"], 0.60 if big and p == 95 else None)
        add(f"{n} 全量刷新/s", refresh["ops_s"], -0.40 if big else None)
        add(f"{n} 登录时服务端 CPU (%)", login["server_cpu_pct"])
        add(f"{n} 每次登录 CPU (ms)", 10 * login["server_cpu_pct"] / login["ops_s"],
            0.50 if big else None)
        add(f"{n} 刷新时服务端 CPU (%)", refresh["server_cpu_pct"])
        add(f"{n} 服务端 RSS (MiB)", refresh["server_rss_mib"], 0.30 if big else None)
        add(f"{n} 服务端线程数", refresh["server_threads"])
        add(f"{n} 服务端 FD 数", refresh["server_fds"])
    return values


def compare(directory):
    results = {}
    for version in ("parent", "current"):
        data = json.loads((directory / f"{version}.json").read_text())
        if data["mode"] != "folly":
            raise ValueError("Expected Folly for both revisions")
        settings = (data["levels"], data["file_mib"])
        if results and settings != expected:
            raise ValueError("Workload mismatch")
        expected = settings
        results[version] = metrics(data)
    lines = ["## Folly Release 性能对比", "",
             f"同一运行器，24 个登录工作线程，文件大小 {expected[1]} MiB。"
             "各档登录耗时取本档新增连接，刷新覆盖该档全部连接。CPU 按单核 100% 计算。", "",
             "| 指标 | 父提交 | 当前提交 | 变化 |",
             "|---|---:|---:|---:|"]
    failures = []
    for label, (value, limit) in results["current"].items():
        baseline = results["parent"][label][0]
        delta = value / baseline - 1 if baseline else None
        change = f"{delta:+.1%}" if delta is not None else "—"
        if limit is not None and (delta < limit if limit < 0 else delta > limit):
            failures.append(f"folly {label} {change} (阈值 {limit:+.0%})")
        lines.append(f"| {label} | {baseline:,.2f} | {value:,.2f} | {change} |")
    lines.extend(["", "### 退化检查", ""])
    lines.extend(["- " + item for item in failures] or ["通过。"])
    report = "\n".join(lines) + "\n"
    (directory / "summary.md").write_text(report)
    print(report)
    return failures


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    sys.exit(1 if compare(args.directory) else 0)
