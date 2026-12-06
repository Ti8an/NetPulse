"""Read bounded TCP/UDP metadata from a local PCAP or PCAPNG using TShark."""
import csv
from datetime import datetime, timezone
import ipaddress
from pathlib import Path
import subprocess
import tempfile

FIELDS = (
    "frame.time_epoch", "ip.src", "ipv6.src", "ip.dst", "ipv6.dst",
    "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
    "tcp.flags", "tcp.seq_raw", "tcp.ack_raw",
)
MAX_PACKETS = 500_000


def metadata(path):
    if path.stat().st_size > 128 * 1024 * 1024:
        raise ValueError("Packet file exceeds 128 MiB")
    command = ["tshark", "-n", "-r", str(path.resolve()), "-c", str(MAX_PACKETS),
               "-Y", "tcp or udp", "-T", "fields", "-E", "occurrence=f"]
    for field in FIELDS:
        command.extend(("-e", field))
    with tempfile.TemporaryDirectory(prefix="netpulse-") as workdir:
        home = Path(workdir)
        with (home / "metadata.tsv").open("w+", encoding="utf-8", newline="") as output:
            try:
                result = subprocess.run(command, stdout=output, stderr=subprocess.DEVNULL,
                                        timeout=60, check=False)
            except FileNotFoundError:
                raise ValueError("Install TShark to read PCAP or PCAPNG") from None
            except subprocess.TimeoutExpired:
                raise ValueError("TShark reached the 60-second reading limit") from None
            if result.returncode:
                raise ValueError(f"TShark could not read the packet file (exit {result.returncode})")
            output.seek(0)
            for record in csv.reader(output, delimiter="\t"):
                if len(record) != len(FIELDS):
                    continue
                stamp, src4, src6, dst4, dst6, t_src, t_dst, u_src, u_dst, flags, seq, ack = record
                try:
                    flag_bits = int(flags, 16) if flags else 0
                    yield (
                        datetime.fromtimestamp(float(stamp), timezone.utc),
                        (ipaddress.ip_address(src4 or src6), int(t_src or u_src)),
                        (ipaddress.ip_address(dst4 or dst6), int(t_dst or u_dst)),
                        "TCP" if flags else "UDP",
                        "".join(flag for flag, bit in (("S", 2), (".", 16), ("R", 4), ("F", 1))
                                if flag_bits & bit),
                        int(seq) if seq else None,
                        int(ack) if ack and flag_bits & 16 else None,
                    )
                except (ValueError, OverflowError, OSError):
                    continue
