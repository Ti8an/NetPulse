import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class ReportTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.input = self.folder / "input.csv"
        self.output = self.folder / "reports" / "example.csv"

    def run_report(self, *args):
        return subprocess.run([sys.executable, str(ROOT / "compare.py"), str(self.input),
                               "-o", str(self.output), *args], cwd=self.folder, text=True,
                              capture_output=True, timeout=15)

    def test_generates_safe_html_json_csv_and_vpn(self):
        with self.input.open("w", encoding="utf-8-sig", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(("UTC", "Port", "Protocol", "Status", "Ms", "GeoIP", "Target", "Detail"))
            writer.writerow(("2026-01-01T00:00:09Z", "443", "TCP", "OPEN", "1", "",
                             "203.0.113.10", '= "<script>alert(1)</script>" & Привет'))
        (self.folder / "client.txt").write_text("<img src=x onerror=alert(1)>", encoding="utf-8")
        result = self.run_report("--vpn", str(self.input))
        self.assertEqual(result.returncode, 0, result.stderr)
        html = self.output.with_suffix(".html").read_text(encoding="utf-8")
        self.assertNotIn("<script>", html)
        self.assertNotIn("<img", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertIn("Привет", html)
        payload = json.loads(self.output.with_suffix(".json").read_text(encoding="utf-8"))
        self.assertEqual({row["Mode"] for row in payload["probes"]}, {"DIRECT", "VPN"})
        with self.output.open(encoding="utf-8-sig", newline="") as stream:
            self.assertTrue(next(csv.DictReader(stream))["Detail"].startswith("'="))

    def test_damaged_csv_has_friendly_exit(self):
        self.input.write_text("UTC,Port\n", encoding="utf-8")
        result = self.run_report()
        self.assertEqual(result.returncode, 2)
        self.assertIn("missing", result.stderr)
        self.assertFalse(self.output.exists())

    def test_damaged_capture_has_friendly_exit(self):
        result = self.run_report(str(self.folder))
        self.assertEqual(result.returncode, 2)
        self.assertIn("client-ip.txt", result.stderr)
