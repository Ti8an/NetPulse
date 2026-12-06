import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux Bash and GNU timeout required")
class ServerTests(unittest.TestCase):
    def test_capture_finishes_and_writes_status(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            tcpdump = folder / "tcpdump"
            tcpdump.write_text("#!/usr/bin/env bash\n"
                               "echo 'listening on any' >&2\n"
                               "echo '0 packets dropped by kernel' >&2\n", encoding="utf-8")
            tcpdump.chmod(0o700)
            env = dict(os.environ, PATH=f"{temp}{os.pathsep}{os.environ['PATH']}",
                       NETPULSE_OUT=str(folder / "run"))
            result = subprocess.run(["bash", str(ROOT / "linux.sh"), "capture", "198.51.100.9", "2", "443"],
                                    env=env, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((folder / "run/capture-exit.txt").read_text().strip(), "0")
            self.assertEqual((folder / "run").stat().st_mode & 0o777, 0o700)

    def test_signal_stops_only_capture_and_writes_status(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            tcpdump = folder / "tcpdump"
            tcpdump.write_text("#!/usr/bin/env bash\n"
                               "trap 'exit 0' TERM INT\n"
                               "echo 'listening on any' >&2\nsleep 30\n", encoding="utf-8")
            tcpdump.chmod(0o700)
            env = dict(os.environ, PATH=f"{temp}{os.pathsep}{os.environ['PATH']}",
                       NETPULSE_OUT=str(folder / "run"))
            command = ["bash", str(ROOT / "linux.sh"), "capture", "198.51.100.9", "30", "443"]
            with subprocess.Popen(command, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as proc:
                try:
                    deadline = time.monotonic() + 5
                    stderr = folder / "run/capture-stderr.txt"
                    while time.monotonic() < deadline:
                        if stderr.is_file() and "listening" in stderr.read_text():
                            break
                        time.sleep(0.02)
                    else:
                        self.fail("Synthetic capture never became ready")
                    proc.send_signal(signal.SIGTERM)
                    self.assertEqual(proc.wait(timeout=8), 143)
                    self.assertEqual((folder / "run/capture-exit.txt").read_text().strip(), "143")
                finally:
                    if proc.poll() is None:
                        proc.kill()
