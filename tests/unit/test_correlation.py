import ipaddress
from pathlib import Path
import tempfile
import unittest

from core.netpulse.compare import Capture, assess, packet


def capture_fixture(folder, dropped=0, status="124", conflicting=False):
    data = {
        "client-ip.txt": "198.51.100.9",
        "ports.txt": "443",
        "capture-start.txt": "2026-01-01T00:00:00Z",
        "capture-end.txt": "2026-01-01T00:00:20Z",
        "capture-stderr.txt": f"listening on any\n{dropped} packets dropped by kernel\n",
        "capture-exit.txt": status,
        "capture.txt": (
            "2026-01-01 00:00:09.100000 IP 198.51.100.9.65500 > 192.0.2.12.443: Flags [S], seq 4294967295\n"
            "2026-01-01 00:00:09.150000 IP 198.51.100.9.65500 > 192.0.2.12.443: Flags [S], seq 4294967295\n"
            "2026-01-01 00:00:09.200000 IP 192.0.2.12.443 > 198.51.100.9.65500: Flags [S.], seq 22, ack "
            + ("99" if conflicting else "0") + "\n"
        ),
    }
    for name, body in data.items():
        (folder / name).write_text(body, encoding="utf-8")


class CorrelationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.row = dict(UTC="2026-01-01T00:00:09Z", Port="443", Protocol="TCP", Status="TIMEOUT",
                        Ms="500", GeoIP="", Target="203.0.113.10", LocalEndpoint="192.0.2.33:45000")
        self.source = ipaddress.ip_address("198.51.100.9")

    def test_sequence_and_nat(self):
        capture_fixture(self.folder)
        result = assess(self.row, Capture(self.folder), self.source)
        self.assertEqual(result["Confidence"], "Possible")
        self.assertEqual(result["SYN_ACK"], 1)
        self.assertEqual(result["SYN_retransmissions"], 1)
        self.assertIn("Sequence and NAT-side tuple", result["Correlation"])

    def test_ssh_capture_requires_matching_client_source_port(self):
        capture_fixture(self.folder)
        result = assess(self.row, Capture(self.folder), self.source, ssh_ports=(443,))
        self.assertIn("requires a matching client source port", result["Correlation"])
        self.assertEqual(result["Confidence"], "Inconclusive")

    def test_conflicting_sequence(self):
        capture_fixture(self.folder, conflicting=True)
        result = assess(self.row, Capture(self.folder), self.source)
        self.assertEqual(result["Confidence"], "Inconclusive")
        self.assertIn("Conflicting", result["Correlation"])

    def test_missing_packets(self):
        capture_fixture(self.folder)
        (self.folder / "capture.txt").write_text("", encoding="utf-8")
        result = assess(self.row, Capture(self.folder), self.source)
        self.assertEqual(result["Correlation"], "No matching request")
        self.assertEqual(result["Confidence"], "Inconclusive")

    def test_capture_quality(self):
        for dropped, status in ((1, "124"), (0, "153")):
            with self.subTest(dropped=dropped, status=status):
                capture_fixture(self.folder, dropped, status)
                result = assess(self.row, Capture(self.folder), self.source)
                self.assertEqual(result["Confidence"], "Inconclusive")

    def test_incomplete_window(self):
        capture_fixture(self.folder)
        self.row["UTC"] = "2026-01-01T00:00:00Z"
        result = assess(self.row, Capture(self.folder), self.source)
        self.assertEqual(result["Correlation"], "Incomplete time coverage")

    def test_ipv6_and_bad_packet(self):
        self.assertIsNone(packet("unrecognized data"))
        self.assertEqual(packet("2026-01-01 00:00:09.200000 IP6 2001:db8::1.33 > "
                                "2001:db8::2.443: Flags [F.]").flags, "F.")
