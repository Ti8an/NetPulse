import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class PrivacyTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.probes = self.directory / "probe.csv"
        self.output = self.directory / "export.csv"
        with self.probes.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(("UTC", "Port", "Protocol", "Status", "Ms", "GeoIP", "Target", "Source",
                             "Mode", "Detail", "Computer"))
            writer.writerow(("2026-03-17T09:30:25Z", "443", "TCP", "OPEN", "12", "198.51.100.9",
                             "203.0.113.10", "198.51.100.9", "DIRECT", "synthetic-secret marker", "host.test"))
        (self.directory / "client.txt").write_text("private inventory marker", encoding="utf-8")

    def generate(self, source, output, *options):
        return subprocess.run([sys.executable, str(ROOT / "compare.py"), str(source),
                               "-o", str(output), *options], text=True, capture_output=True, timeout=10)

    def test_sanitized_export_excludes_private_data_in_all_formats(self):
        result = self.generate(self.probes, self.output, "--sanitized")
        self.assertEqual(result.returncode, 0, result.stderr)
        for suffix in (".html", ".json", ".csv"):
            export = self.output.with_suffix(suffix).read_text(encoding="utf-8-sig")
            for excluded in ("198.51.100.9", "203.0.113.10", "private inventory marker",
                             "synthetic-secret marker", "host.test", "2026-03-17"):
                self.assertNotIn(excluded, export)
        data = json.loads(self.output.with_suffix(".json").read_text())
        self.assertTrue(data["sanitized"])
        row = data["probes"][0]
        self.assertEqual(row["Source"], row["GeoIP"])
        self.assertNotEqual(row["Source"], row["Target"])
        self.assertEqual(row["Status"], "OPEN")
        self.assertIn("Content-Security-Policy", self.output.with_suffix(".html").read_text())

    def test_output_may_not_overwrite_input(self):
        result = self.generate(self.probes, self.probes)
        self.assertEqual(result.returncode, 2)
        self.assertIn("overwrite", result.stderr)

    def test_input_link_is_rejected_if_platform_allows_links(self):
        alias = self.directory / "alias.csv"
        try:
            alias.symlink_to(self.probes)
        except (OSError, NotImplementedError) as error:
            self.skipTest(f"Symlinks unavailable ({type(error).__name__})")
        result = self.generate(alias, self.output, "--sanitized")
        self.assertEqual(result.returncode, 2)
        self.assertIn("without links", result.stderr)
        self.assertFalse(self.output.exists())
