import json
from pathlib import Path
import tempfile
import unittest

from core.netpulse.config import ROOT, load_config, target_address


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.example = ROOT / "config/config.example.json"

    def test_example(self):
        config = load_config(self.example)
        self.assertEqual(config["network"]["target"], "203.0.113.10")
        self.assertEqual(config["server"]["allowed_clients"], [])
        self.assertEqual(Path(config["output_directory"]), ROOT / "results")

    def test_invalid_target(self):
        for value in ("192.0.2.999", "2001:db8:::1", "https://example.org", "-example.org"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                target_address(value)

    def test_ipv6_and_dns(self):
        self.assertEqual(target_address("2001:db8::1"), "2001:db8::1")
        self.assertEqual(target_address("example.org."), "example.org.")

    def test_limits_and_types(self):
        for key, value in (("tcp_ports", [0]), ("tcp_ports", [65536]), ("tcp_ports", [True]),
                           ("timeout_ms", 0), ("interval_seconds", -1), ("attempts", 101)):
            with self.subTest(key=key, value=value), tempfile.TemporaryDirectory() as workdir:
                config = json.loads(self.example.read_text(encoding="utf-8"))
                config["network"][key] = value
                path = Path(workdir) / "config.json"
                path.write_text(json.dumps(config), encoding="utf-8")
                with self.assertRaises(ValueError):
                    load_config(path)

    def test_invalid_server_client(self):
        with tempfile.TemporaryDirectory() as workdir:
            config = json.loads(self.example.read_text(encoding="utf-8"))
            config["server"]["allowed_clients"] = ["2001:db8::1/64"]
            path = Path(workdir) / "config.json"
            path.write_text(json.dumps(config), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unscoped IP"):
                load_config(path)

    def test_missing_config(self):
        with tempfile.TemporaryDirectory() as workdir:
            with self.assertRaisesRegex(ValueError, "Copy config/config.example.json"):
                load_config(Path(workdir) / "missing.json")
