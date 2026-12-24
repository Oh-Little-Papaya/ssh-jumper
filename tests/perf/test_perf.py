import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from benchmark import check_growth
from report import compare
from micro import REPEATS, paired, sample


class PerformanceChecks(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        row = dict(ops_s=100, p50_ms=10, p95_ms=15, p99_ms=20, samples=100, seconds=1.2, passes=4,
                   server_rss_mib=20, server_threads=13, server_fds=115, server_cpu_pct=50)
        self.test_data = dict(
            levels=[100], file_mib=64, load={"100": dict(login=row.copy(), refresh=row.copy())},
            micro=[dict(p50_tps=100, relay_rtt_us_p50=10, relay_rtt_us_p95=15,
                        relay_rtt_us_p99=20) for _ in range(REPEATS)],
            files=[dict(upload_mib_s=100, download_mib_s=100, upload_ready_ms=10,
                        download_ready_ms=10) for _ in range(3)])
        self.test_data["mode"] = "folly"
        (self.root / "parent.json").write_text(json.dumps(self.test_data))

    def evaluate(self):
        (self.root / "current.json").write_text(json.dumps(self.test_data))
        with contextlib.redirect_stdout(io.StringIO()):
            return compare(self.root)

    def test_same_and_faster(self):
        self.assertEqual(self.evaluate(), [])
        for sample in self.test_data["files"]:
            sample["download_mib_s"] = 200
        for sample in self.test_data["micro"]:
            sample["relay_rtt_us_p95"] = 5
        self.assertEqual(self.evaluate(), [])

    def test_one_outlier_does_not_gate(self):
        self.test_data["micro"][0]["p50_tps"] = 1
        self.test_data["files"][0]["upload_mib_s"] = 1
        self.assertEqual(self.evaluate(), [])

    def test_order_alternates(self):
        with patch("micro.sample", return_value={"p50_tps": 1}) as run, contextlib.redirect_stdout(io.StringIO()):
            paired(self.root)
        names = [call.args[0].name for call in run.call_args_list]
        self.assertEqual(len(names), 2 * REPEATS)
        self.assertEqual(names[:2], ["parent", "current"])
        self.assertEqual(names[2:4], names[:2][::-1])

    def test_regression_directions(self):
        for sample in self.test_data["files"]:
            sample["upload_mib_s"] = 50
        for sample in self.test_data["micro"]:
            sample["relay_rtt_us_p95"] = 30
        self.test_data["load"]["100"]["refresh"]["server_rss_mib"] = 50
        errors = self.evaluate()
        self.assertEqual(len(errors), 3)
        self.assertTrue(all(e.startswith("folly ") for e in errors))

    def test_reject_other_executor(self):
        self.test_data["mode"] = "std"
        with self.assertRaises(ValueError):
            self.evaluate()
        with patch("micro.sp.check_output", return_value="MODE=std"):
            with self.assertRaises(RuntimeError):
                sample(self.root)

    def test_incomplete_load_fails(self):
        self.test_data["load"]["100"]["refresh"]["samples"] = 99
        with self.assertRaises(ValueError):
            self.evaluate()

    def test_short_sampling_window_fails(self):
        self.test_data["load"]["100"]["refresh"]["seconds"] = 0.02
        with self.assertRaises(ValueError):
            self.evaluate()

    def test_missing_micro_run_fails(self):
        self.test_data["micro"].pop()
        with self.assertRaises(ValueError):
            self.evaluate()

    def test_different_workload_fails(self):
        self.test_data["file_mib"] = 1
        with self.assertRaises(ValueError):
            self.evaluate()

    def test_soak_growth(self):
        start = {f"{s}_{key}": 10 for s in ("server", "agent") for key in ("fds", "threads", "rss_mib")}
        check_growth(start, start)
        for key in start:
            with self.assertRaises(RuntimeError):
                check_growth(start, dict(start, **{key: 100}))


if __name__ == "__main__":
    unittest.main()
