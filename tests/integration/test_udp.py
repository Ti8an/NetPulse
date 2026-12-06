import os
from pathlib import Path
import socket
import subprocess
import sys
import unittest

SCRIPT = Path(__file__).resolve().parents[2] / "server/linux/udp_echo.py"
# Test-only fixture, independent of user environment.
TOKEN = "fixture-only-token_7"
PAYLOAD = f"NETPULSE1:{TOKEN}:{'a' * 32}".encode()


class UDPTests(unittest.TestCase):
    def env(self, allowed):
        return dict(os.environ, NETPULSE_ALLOW_UDP_ECHO=allowed, NETPULSE_ECHO_TOKEN=TOKEN)

    def test_requires_experiment_consent(self):
        result = subprocess.run([sys.executable, str(SCRIPT), "127.0.0.1", "443", "127.0.0.1", "1"],
                                env=self.env("0"), text=True, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 2)
        self.assertIn("authorize", result.stderr)

    def test_refuses_occupied_port(self):
        with socket.socket(type=socket.SOCK_DGRAM) as reserved:
            reserved.bind(("127.0.0.1", 0))
            result = subprocess.run([sys.executable, str(SCRIPT), "127.0.0.1",
                                     str(reserved.getsockname()[1]), "127.0.0.1", "1"],
                                    env=self.env("1"), text=True, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 2)
        self.assertIn("bind failed", result.stderr)

    def test_scoped_echo_rejects_bad_token_and_exits(self):
        with socket.socket(type=socket.SOCK_DGRAM) as reserved:
            reserved.bind(("127.0.0.1", 0))
            endpoint = reserved.getsockname()
        with subprocess.Popen([sys.executable, "-u", str(SCRIPT), endpoint[0], str(endpoint[1]),
                               "127.0.0.1", "2"], env=self.env("1"), stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True) as process:
            try:
                self.assertIn("ready", process.stdout.readline())
                with socket.socket(type=socket.SOCK_DGRAM) as client:
                    client.settimeout(0.25)
                    client.sendto(PAYLOAD.replace(b"fixture", b"invalid"), endpoint)
                    with self.assertRaises(TimeoutError):
                        client.recvfrom(512)
                    client.settimeout(1)
                    client.sendto(PAYLOAD, endpoint)
                    self.assertEqual(client.recvfrom(512)[0], PAYLOAD)
                stdout, stderr = process.communicate(timeout=5)
                self.assertEqual(process.returncode, 0, stderr)
                self.assertIn("confirmed=1", stdout)
            finally:
                if process.poll() is None:
                    process.kill()
