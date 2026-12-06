from pathlib import Path
from subprocess import CompletedProcess
import tempfile
import unittest
from unittest.mock import patch

from core.netpulse.tshark import metadata


class TsharkTests(unittest.TestCase):
    def test_raw_sequence_and_flags(self):
        def fake_tshark(command, stdout, **kwargs):
            self.assertIn("-n", command)
            self.assertIn("tcp.seq_raw", command)
            stdout.write("1767225609.1\t198.51.100.9\t\t192.0.2.12\t\t65000\t443\t\t\t0x0012\t0\t42\n")
            return CompletedProcess(command, 0)
        with tempfile.TemporaryDirectory() as workdir:
            path = Path(workdir) / "input.pcapng"
            path.touch()
            with patch("core.netpulse.tshark.subprocess.run", side_effect=fake_tshark):
                row, = metadata(path)
        self.assertEqual(row[3:], ("TCP", "S.", 0, 42))

    def test_missing_tool(self):
        with tempfile.TemporaryDirectory() as workdir:
            path = Path(workdir) / "input.pcap"
            path.touch()
            with patch("core.netpulse.tshark.subprocess.run", side_effect=FileNotFoundError):
                with self.assertRaisesRegex(ValueError, "Install TShark"):
                    list(metadata(path))
