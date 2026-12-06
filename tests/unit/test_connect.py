import socket
import unittest
from unittest.mock import patch

from core.netpulse.probe import check_connection


class ProbeTests(unittest.TestCase):
    def test_timeout(self):
        with patch("core.netpulse.probe.socket.socket") as mock:
            mock.return_value.__enter__.return_value.connect.side_effect = TimeoutError
            row = check_connection(socket.AF_INET, ("127.0.0.1", 0), 443, 0.5, "DIRECT", 1)
        self.assertEqual(row["Status"], "TIMEOUT")

    def test_refused(self):
        with patch("core.netpulse.probe.socket.socket") as mock:
            mock.return_value.__enter__.return_value.connect.side_effect = ConnectionRefusedError
            row = check_connection(socket.AF_INET, ("127.0.0.1", 0), 443, 0.5, "DIRECT", 1)
        self.assertEqual(row["Status"], "REFUSED")

    def test_open_loopback(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            row = check_connection(socket.AF_INET, ("127.0.0.1", 0), listener.getsockname()[1],
                                   0.5, "DIRECT", 1)
        self.assertEqual(row["Status"], "OPEN")
        self.assertTrue(row["LocalEndpoint"].startswith("127.0.0.1:"))
