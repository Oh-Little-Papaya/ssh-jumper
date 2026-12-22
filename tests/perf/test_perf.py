import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from benchmark import check_growth
from report import compare


class PerformanceChecks(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        row = dict(ops_s=100, p50_ms=10, p95_ms=15, p99_ms=20, samples=100,
                   server_rss_mib=20, server_threads=13, server_fds=115, server_cpu_pct=50)
        self.test_data = dict(
            levels=[100], file_mib=64, load={"100": dict(login=row, refresh=row)},
            micro=[dict(p50_tps=100, relay_rtt_us_p50=10, relay_rtt_us_p95=15,
                        relay_rtt_us_p99=20)] * 3,
            files=[dict(upload_mib_s=100, download_mib_s=100, upload_ready_ms=10,
                        download_ready_ms=10)] * 3)
        for mode in ["folly", "std"]:
            for version in ["parent", "current"]:
                (self.root / f"{version}-{mode}.json").write_text(
                    json.dumps(dict(self.test_data, mode=mode)))

    def evaluate(self):
        (self.root / "current-std.json").write_text(json.dumps(dict(self.test_data, mode="std")))
        with contextlib.redirect_stdout(io.StringIO()):
            return compare(self.root)

    def test_same_and_faster(self):
        self.assertEqual(self.evaluate(), [])
        self.test_data["files"][0]["download_mib_s"] = 200
        self.test_data["micro"][0]["relay_rtt_us_p95"] = 5
        self.assertEqual(self.evaluate(), [])

    def test_regression_directions(self):
        self.test_data["files"][0]["upload_mib_s"] = 50
        self.test_data["micro"][0]["relay_rtt_us_p95"] = 30
        self.test_data["load"]["100"]["refresh"]["server_rss_mib"] = 50
        errors = self.evaluate()
        self.assertEqual(len(errors), 3)
        self.assertTrue(all(e.startswith("std ") for e in errors))

    def test_incomplete_load_fails(self):
        self.test_data["load"]["100"]["refresh"]["samples"] = 99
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
