"""Run with: python -m unittest -v"""
import contextlib
import csv
import io
import json
import statistics
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import benchmark
from benchmark import KB, QUICK, Measurement, Settings, identify, measure_time, run


def read_csv(path):
    with open(path, newline="", encoding="utf-8") as file:
        return list(csv.DictReader(file))


class QuickModeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.folder = Path(folder.name)
        with contextlib.redirect_stderr(io.StringIO()):
            run(QUICK, cls.folder)
        cls.raw = read_csv(cls.folder / "timings_raw.csv")
        cls.summary = read_csv(cls.folder / "timings_summary.csv")
        cls.memory = read_csv(cls.folder / "memory_raw.csv")

    def test_summary_matches_every_raw_run(self):
        self.assertEqual({identify(row) for row in self.raw}, {identify(row) for row in self.summary})
        for row in self.summary:
            seconds = [float(r["seconds_per_call"]) for r in self.raw if identify(r) == identify(row)]
            with self.subTest(identify(row)):
                self.assertEqual(len(seconds), QUICK.runs)
                self.assertGreater(min(seconds), 0)
                self.assertAlmostEqual(float(row["mean_seconds"]), statistics.mean(seconds), places=12)
                self.assertAlmostEqual(float(row["median_seconds"]), statistics.median(seconds), places=12)
                self.assertAlmostEqual(float(row["stdev_seconds"]), statistics.stdev(seconds), places=12)

    def test_everything_is_measured(self):
        sizes = [str(size) for size in QUICK.sizes]
        expected = {("Generate key pair", v, "") for v in ("Ed25519", "X25519", "RSA-3072")}
        expected |= {("Handshake through the server", "Our protocol", "")}
        expected |= {(o, v, s) for o in ("Sign", "Verify") for v in ("Ed25519", "RSA-3072") for s in sizes}
        expected |= {(o, "AES-256-GCM", s) for o in ("Encrypt", "Decrypt") for s in sizes}
        expected |= {(o, v, s) for o in ("Send message through the server", "Send file through the server")
                     for v in ("Insecure baseline", "Our protocol") for s in sizes}
        measured = {identify(row) for row in self.summary}
        self.assertEqual(expected - measured, set())
        self.assertEqual({identify(row) for row in self.memory}, measured)

    def test_tables_graphs_and_computer_details_are_saved(self):
        text = (self.folder / "summary.md").read_text(encoding="utf-8")
        self.assertIn("What `tracemalloc` cannot see", text)
        details = json.loads((self.folder / "environment.json").read_text(encoding="utf-8"))
        for name in ("operating_system", "processor", "python", "cryptography", "openssl"):
            self.assertTrue(details[name])
            self.assertIn(details[name], text)
        graphs = list((self.folder / "graphs").glob("*.png"))
        self.assertEqual(len(graphs), 6)
        for graph in graphs:
            self.assertTrue(graph.read_bytes().startswith(b"\x89PNG"))


class TimingTests(unittest.TestCase):
    def test_only_the_call_is_timed(self):
        clock = [0.0]

        def spend(seconds):
            clock[0] += seconds

        item = Measurement("Test", "Test", KB, call=lambda _: spend(1), prepare=lambda: spend(50),
                           clean_up=lambda prepared, result: spend(50))
        with mock.patch.object(benchmark, "perf_counter", lambda: clock[0]):
            rows = measure_time(item, Settings("test", (), runs=4, warmups=2, memory_runs=1))
        self.assertEqual([row["seconds_per_call"] for row in rows], [1, 1, 1, 1])


if __name__ == "__main__":
    unittest.main()
