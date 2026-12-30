import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

P = Path(__file__).resolve().parents[1] / "tools/boot-smoke.py"
S = importlib.util.spec_from_file_location("boot_smoke", P)
M = importlib.util.module_from_spec(S)
S.loader.exec_module(M)

class BootMarkerTests(unittest.TestCase):
    def setUp(self):
        self.good = json.dumps(M.EXPECTED).encode()

    def test_exact_marker(self):
        self.assertTrue(M.marker_seen(self.good + b"\r\n"))

    def test_console_prefix(self):
        self.assertTrue(M.marker_seen(b"[   6.8] gc-os[123]: " + self.good + b"\n"))

    def test_incomplete_line(self):
        self.assertFalse(M.marker_seen(self.good))

    def test_wrong_scope(self):
        self.assertFalse(M.marker_seen(self.good.replace(b"development-image-marker", b"unqualified-host") + b"\n"))

    def test_extra_property(self):
        self.assertFalse(M.marker_seen(self.good[:-1] + b', "extra": true}\n'))

    def test_duplicate_key(self):
        self.assertFalse(M.marker_seen(self.good[:-1] + b', "schema": 1}\n'))

    def test_wrong_type(self):
        self.assertFalse(M.marker_seen(self.good.replace(b'"schema": 1', b'"schema": true') + b"\n"))

    def test_non_console_prefix(self):
        self.assertFalse(M.marker_seen(b"kernel command line: " + self.good + b"\n"))

    def test_log_limit(self):
        self.assertFalse(M.marker_seen(b"x" * M.LIMIT + self.good))

    def test_untrusted_path(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "file,format=qcow2"
            p.touch()
            with self.assertRaises(ValueError):
                M.safe_file(str(p))

    def test_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "file"
            p.touch()
            link = Path(d) / "link"
            link.symlink_to(p)
            with self.assertRaises(ValueError):
                M.safe_file(str(link))

    def test_development_measurements(self):
        r = M.measurements([25.0, 30.0, 40.0], 1024**3, 700 * 1024**2)
        self.assertTrue(r["development_budget_pass"])
        self.assertEqual(r["median_seconds"], 30.0)
        self.assertFalse(r["release_optimization_qualified"])

    def test_slow_trial_fails_budget(self):
        self.assertFalse(M.measurements([25.0, 30.0, 121.0], 1024**3,
                         700 * 1024**2)["development_budget_pass"])

    def test_incomplete_trial_fails_budget(self):
        self.assertFalse(M.measurements([25.0, None], 1024**3,
                         700 * 1024**2)["development_budget_pass"])

    def test_storage_budget(self):
        self.assertFalse(M.measurements([25.0, 30.0, 40.0], 3 * 1024**3,
                         700 * 1024**2)["development_budget_pass"])
        self.assertFalse(M.measurements([25.0, 30.0, 40.0], 2 * 1024**3,
                         2 * 1024**3)["development_budget_pass"])

if __name__ == "__main__":
    unittest.main()
