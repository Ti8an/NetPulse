import csv
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class MonitorTests(unittest.TestCase):
    def test_loopback_monitor_overrides_example_and_writes_retries(self):
        with tempfile.TemporaryDirectory() as workdir, socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            output = Path(workdir) / "probe result.csv"
            result = subprocess.run(
                [sys.executable, str(ROOT / "core/netpulse/probe.py"), "--config",
                 str(ROOT / "config/config.example.json"), "--target", "127.0.0.1", "--ports",
                 str(listener.getsockname()[1]), "--attempts", "2", "--mode", "VPN",
                 "--duration-seconds", "3", "-o", str(output)],
                cwd=workdir, capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            with output.open(encoding="utf-8-sig", newline="") as stream:
                rows = list(csv.DictReader(stream))
            self.assertEqual([(row["Attempt"], row["Status"], row["Mode"]) for row in rows],
                             [("1", "OPEN", "VPN"), ("2", "OPEN", "VPN")])

    def test_documentation_address_cannot_run(self):
        result = subprocess.run(
            [sys.executable, str(ROOT / "core/netpulse/probe.py"), "--config",
             str(ROOT / "config/config.example.json")],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("documentation address", result.stderr)
