#!/usr/bin/env python3
"""Correlate NetPulse client probes with a scoped Linux capture, offline."""
import argparse
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
import csv
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from html import escape
import ipaddress
import json
import os
from pathlib import Path
import re
from stat import FILE_ATTRIBUTE_REPARSE_POINT, S_ISREG
from tempfile import NamedTemporaryFile

if __package__:
    from .config import VERSION
    from .privacy import sanitize
    from .tshark import metadata
else:
    from config import VERSION
    from privacy import sanitize
    from tshark import metadata

REQUIRED = {"UTC", "Target", "Port", "Protocol", "Status", "Ms", "GeoIP"}
LINE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+)\s+.*?\bIP6?\s+(\S+) > (\S+):\s*(.*)")
FLAGS = re.compile(r"Flags \[([^]]+)\]")
SEQ = re.compile(r"\bseq (\d+)")
ACK = re.compile(r"\back (\d+)")
MAX_INPUT_BYTES = 128 * 1024 * 1024
MAX_PROBE_BYTES = 4 * 1024 * 1024
MAX_PROBES = 20_000
MAX_METADATA_PACKETS = 500_000


def utc(value):
    stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if stamp.tzinfo is None:
        raise ValueError("UTC timestamps require a timezone")
    return stamp.astimezone(timezone.utc)


def endpoint(value):
    host, port = value.rsplit(".", 1)
    return ipaddress.ip_address(host), int(port)


@dataclass(frozen=True, slots=True)
class Packet:
    stamp: datetime
    source: tuple
    destination: tuple
    protocol: str
    flags: str
    seq: int | None
    ack: int | None


def packet(line):
    match = LINE.match(line)
    if not match:
        return None
    stamp, source, destination, detail = match.groups()
    flags, seq, ack = FLAGS.search(detail), SEQ.search(detail), ACK.search(detail)
    if not flags and not re.search(r"\bUDP\b", detail, re.I):
        return None
    try:
        return Packet(utc(stamp + "Z"), endpoint(source), endpoint(destination),
                      "TCP" if flags else "UDP", flags[1] if flags else "",
                      int(seq[1]) if seq else None, int(ack[1]) if ack else None)
    except ValueError:
        return None


class ReportDataError(ValueError):
    """Report validation message with no input contents."""


def require_regular(path):
    info = path.lstat()
    if not S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT:
        raise ReportDataError("Report inputs must be regular files, without links or reparse points")
    return info


def read_text(path, max_bytes=MAX_INPUT_BYTES):
    require_regular(path)
    with path.open("rb") as stream:
        data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"{path.name} exceeds the input limit")
    return data.decode("utf-8-sig")


def read_packets(path):
    if require_regular(path).st_size > MAX_INPUT_BYTES:
        raise ValueError("Text capture exceeds the input limit")
    with path.open(encoding="utf-8-sig") as stream:
        for index, line in enumerate(iter(lambda: stream.readline(4097), ""), 1):
            if index > MAX_METADATA_PACKETS or len(line) > 4096:
                raise ValueError("Text capture exceeds the metadata record limit")
            item = packet(line)
            if item is not None:
                yield item


class Capture:
    def __init__(self, path, packet_file=None):
        self.client = ipaddress.ip_address(read_text(path / "client-ip.txt", 1024).strip())
        self.ports = {int(value) for value in read_text(path / "ports.txt", 4096).strip().split(",")}
        self.start = utc(read_text(path / "capture-start.txt", 1024).strip())
        self.end = utc(read_text(path / "capture-end.txt", 1024).strip())
        if self.end < self.start:
            raise ValueError("Capture end precedes its start")
        stderr = read_text(path / "capture-stderr.txt", 65536)
        dropped = re.search(r"(\d+) packets dropped by kernel", stderr)
        status = path / "capture-exit.txt"
        self.health = "UNVERIFIED"
        if dropped and int(dropped[1]) > 0:
            self.health = "KERNEL_DROPS_REPORTED"
        elif (dropped and "listening on" in stderr and status.is_file()
              and read_text(status, 1024).strip() in {"0", "124"}):
            self.health = "NO_KERNEL_DROPS_REPORTED"
        if packet_file is None:
            packets = read_packets(path / "capture.txt")
        else:
            self.health = "IMPORTED_UNVERIFIED"
            require_regular(packet_file)
            packets = (Packet(*fields) for fields in metadata(packet_file))
        self.packets = sorted(packets, key=lambda item: item.stamp)
        self.stamps = [item.stamp for item in self.packets]

    def window(self, start, end):
        first, last = bisect_left(self.stamps, start), bisect_right(self.stamps, end)
        return self.packets[first:last] if last - first <= 4096 else None


def assess(row, capture=None, source_override=None, tolerance=2, ssh_ports=(22,)):
    started = utc(row["UTC"])
    port = int(row["Port"])
    duration = int(row["Ms"])
    ipaddress.ip_address(row["Target"])
    protocol, status = row["Protocol"], row["Status"]
    if not 1 <= port <= 65535 or not 0 <= duration <= 86_400_000 or protocol not in {"TCP", "UDP"}:
        raise ValueError("Invalid probe port, duration or protocol")
    row.update(Port=str(port), Ms=str(duration))
    row.update(Confidence="Inconclusive", Assessment="Probe does not establish a cause",
               Correlation="Not tested", CaptureHealth=capture.health if capture else "Not tested",
               Inbound=0, Outbound=0, SYN=0, SYN_ACK=0, ACK=0, RST=0, FIN=0, SYN_retransmissions=0)
    if status in {"OPEN", "UDP_CONFIRMED", "REFUSED", "LOCAL_BIND_ERROR", "ACCESS_DENIED"}:
        row["Confidence"] = "Confirmed"
        row["Assessment"] = {
            "OPEN": "Client connected", "UDP_CONFIRMED": "Client received the expected echo",
            "REFUSED": "Client received a refusal; origin is unverified",
            "LOCAL_BIND_ERROR": "Client socket setup failed", "ACCESS_DENIED": "Client reported access denied",
        }[status]
    if capture is None:
        return row
    try:
        source = ipaddress.ip_address(source_override or row["GeoIP"])
    except ValueError:
        return row
    finished = started + timedelta(milliseconds=duration)
    spread = timedelta(seconds=tolerance)
    if source != capture.client or port not in capture.ports:
        return row
    if started - spread < capture.start or finished + spread > capture.end:
        row["Correlation"] = "Incomplete time coverage"
        return row
    window = capture.window(started - spread, finished + spread)
    if window is None:
        row["Correlation"] = "Packet window exceeds analysis limit"
        return row
    events = [item for item in window if item.protocol == protocol]
    inbound = [item for item in events if item.source[0] == source and item.destination[1] == port]
    initial = [item for item in inbound if protocol == "UDP" or ("S" in item.flags and "." not in item.flags)]
    if protocol == "TCP" and port in ssh_ports:
        local_port = row.get("LocalEndpoint", "").rpartition(":")[2]
        initial = [item for item in initial if str(item.source[1]) == local_port]
        if not initial:
            row["Correlation"] = "SSH port requires a matching client source port"
            return row
    flows = {(item.source, item.destination, item.seq if protocol == "TCP" else None) for item in initial}
    if len(flows) != 1:
        row["Correlation"] = "Ambiguous" if flows else "No matching request"
        return row
    peer, server, seq = next(iter(flows))
    inbound = [item for item in inbound if item.source == peer and item.destination == server]
    outbound = [item for item in events if item.source == server and item.destination == peer]
    synack = [item for item in outbound if "S" in item.flags and "." in item.flags
              and (seq is None or item.ack is None or item.ack == (seq + 1) % (2 ** 32))]
    seq_verified = any(item.ack is not None and seq is not None for item in synack)
    if protocol == "TCP" and any("S" in item.flags and "." in item.flags and item not in synack
                                 for item in outbound):
        row["Correlation"] = "Conflicting TCP sequence evidence"
        return row
    row.update(Correlation="Sequence and NAT-side tuple heuristic" if seq_verified else "Time and NAT-side tuple heuristic",
               Inbound=len(inbound), Outbound=len(outbound), SYN=len(initial) if protocol == "TCP" else 0,
               SYN_ACK=len(synack), ACK=sum("." in item.flags and "S" not in item.flags
                                           for item in inbound + outbound),
               RST=sum("R" in item.flags for item in inbound + outbound),
               FIN=sum("F" in item.flags for item in inbound + outbound),
               SYN_retransmissions=(len(initial) - 1) if protocol == "TCP" and seq is not None else 0)
    if row["Confidence"] != "Confirmed":
        if capture.health != "NO_KERNEL_DROPS_REPORTED":
            row["Assessment"] = "Capture quality is unverified or limited"
        elif synack:
            row.update(Confidence="Possible", Assessment="Server-side SYN-ACK observed; inspect return path and client")
        elif any("R" in item.flags for item in outbound):
            row.update(Confidence="Possible", Assessment="Server-side RST observed; inspect listener and firewall")
        elif not outbound:
            row.update(Confidence="Possible", Assessment="Request observed without a matching server reply in the window")
    return row


def probes(path, mode=None):
    if require_regular(path).st_size > MAX_PROBE_BYTES:
        raise ReportDataError("Probe CSV exceeds the input limit")
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream, strict=True)
        fields = reader.fieldnames or []
        if not REQUIRED.issubset(fields) or len(set(fields)) != len(fields) or len(fields) > 40:
            raise ReportDataError("Probe CSV has missing, duplicate or excessive columns")
        rows = []
        for row in reader:
            if len(rows) >= MAX_PROBES or None in row or None in row.values():
                raise ReportDataError("Probe CSV contains malformed rows or exceeds the record limit")
            rows.append(row)
    if not rows:
        raise ReportDataError("Probe CSV contains no probes")
    for row in rows:
        row["Mode"] = mode or row.get("Mode") or "UNSPECIFIED"
    return rows


def summary(rows):
    counts = Counter((row["Mode"], row["Port"], row["Protocol"], row["Status"]) for row in rows)
    return [dict(Mode=mode, Port=port, Protocol=protocol, Status=status, Count=count)
            for (mode, port, protocol, status), count in sorted(counts.items())]


def table(rows, fields):
    head = "".join(f"<th scope='col'>{escape(key)}</th>" for key in fields)
    body = "".join("<tr>" + "".join(f"<td>{escape(str(row.get(key, '')))}</td>" for key in fields)
                   + "</tr>" for row in rows)
    return f"<div class='scroll'><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>"


def render(rows, inventories, sanitized=False):
    counts = summary(rows)
    groups = defaultdict(list)
    for row in rows:
        if row["Protocol"] == "TCP":
            groups[row["Mode"], row["Port"]].append(row)
    stability = "".join(
        f"<p>{escape(mode)} TCP {escape(port)} "
        f"<meter min='0' max='{len(group)}' value='{sum(row['Status'] == 'OPEN' for row in group)}'></meter> "
        f"{sum(row['Status'] == 'OPEN' for row in group)}/{len(group)}</p>"
        for (mode, port), group in sorted(groups.items())
    )
    inventory = "".join(f"<details><summary>{escape(name)}</summary><pre>{escape(body)}</pre></details>"
                        for name, body in inventories)
    label = ("Sharing export. Address labels are scoped to this export. The timeline shows relative timing."
             if sanitized else "Private local report. Contains diagnostic details.")
    return f"""<!doctype html>
<html lang="en"><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NetPulse report</title>
<style>
:root {{color-scheme:light dark;font:16px system-ui}}
body {{max-width:90rem;margin:auto;padding:2rem}}
.scroll,pre {{overflow:auto}} table {{width:100%;border-collapse:collapse}}
th,td {{padding:.55rem;border-bottom:1px solid #888;text-align:left;white-space:nowrap}}
meter {{width:12rem}} details {{margin:1rem 0}}
</style>
<h1>NetPulse diagnostic report</h1><p>{label}</p>
<h2>Executive summary</h2>
<p>{len(rows)} probes. Capture quality: {escape(', '.join(sorted({row['CaptureHealth'] for row in rows})))}.</p>
<h2>Availability by mode and port</h2>{table(counts, ('Mode','Port','Protocol','Status','Count'))}
<h2>TCP stability</h2>{stability or '<p>Not tested</p>'}
<h2>UTC timeline and TCP session evidence</h2>
{table(sorted(rows, key=lambda row: utc(row['UTC'])), ('UTC','Mode','Interface','Source','GeoIP','Country','Target','Port','Protocol','Ms','Status','Detail','Confidence','Assessment','Correlation','SYN','SYN_ACK','ACK','RST','FIN','SYN_retransmissions'))}
<h2>Client and server inventory</h2>{inventory or '<p>Not included</p>'}
<h2>Controlled HTTP/TLS experiments</h2><p>Not tested.</p>
<h2>Evidence and limitations</h2>
<p>Confirmed describes a client observation. Likely requires independent corroboration. Possible describes a candidate explanation. Inconclusive denotes insufficient evidence. Not tested denotes unavailable analysis.</p>
<p>Compare time coverage, packet drops, selected routes and the server-facing address. Shared NAT, clock drift and simultaneous SSH connections can make a match ambiguous. An absent packet, a timeout or a DIRECT/VPN difference alone does not establish filtering.</p>
</html>
"""


def csv_value(value):
    if isinstance(value, str) and (value.startswith(("\t", "\r", "\n"))
                                   or value.lstrip().startswith(("=", "+", "-", "@"))):
        return "'" + value
    return value


def write_report(destination, writer, encoding="utf-8"):
    staged = None
    try:
        with NamedTemporaryFile("w", dir=destination.parent, prefix=".netpulse-",
                                encoding=encoding, newline="", delete=False) as stream:
            staged = Path(stream.name)
            writer(stream)
        staged.replace(destination)
    finally:
        if staged is not None:
            staged.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=f"NetPulse {VERSION}")
    parser.add_argument("client_csv", type=Path)
    parser.add_argument("capture_dir", type=Path, nargs="?")
    parser.add_argument("--packet-file", type=Path, help="PCAP or PCAPNG associated with capture_dir")
    parser.add_argument("--vpn-packet-file", type=Path, help="PCAP or PCAPNG associated with --vpn-capture")
    parser.add_argument("--vpn", type=Path, help="Additional VPN probe CSV; primary CSV is labeled DIRECT")
    parser.add_argument("--vpn-capture", type=Path, help="Separate VPN server capture")
    parser.add_argument("--vpn-source-ip", type=ipaddress.ip_address)
    parser.add_argument("--source-ip", type=ipaddress.ip_address, help="Verified server-facing address")
    parser.add_argument("--ssh-port", type=int, action="append", default=[],
                        help="Additional SSH service port requiring an exact client source port")
    parser.add_argument("--clock-tolerance", type=float, default=2)
    parser.add_argument("--sanitized", action="store_true", help="Export allowlisted, pseudonymized data for sharing")
    parser.add_argument("-o", "--output", type=Path, default=Path("combined.csv"))
    args = parser.parse_intermixed_args(argv)
    if args.output.suffix.lower() not in {"", ".csv"}:
        parser.error("--output must be a basename or CSV path")
    if any(not 1 <= port <= 65535 for port in args.ssh_port):
        parser.error("SSH ports must be 1..65535")
    if not 0 <= args.clock_tolerance <= 60:
        parser.error("Clock tolerance must be 0..60 seconds")
    if (args.packet_file and not args.capture_dir) or (args.vpn_packet_file and not args.vpn_capture):
        parser.error("Packet imports require capture metadata for their corresponding mode")
    if (args.vpn_capture or args.vpn_source_ip) and not args.vpn:
        parser.error("VPN capture and source require --vpn")
    try:
        groups = [(args.client_csv, "DIRECT" if args.vpn else None, args.capture_dir, args.source_ip, args.packet_file)]
        if args.vpn:
            groups.append((args.vpn, "VPN", args.vpn_capture, args.vpn_source_ip, args.vpn_packet_file))
        inputs = {path.resolve() for source, _, _, _, _ in groups
                  for path in (source, source.parent / "client.txt")}
        capture_dirs = {path.resolve() for _, _, path, _, _ in groups if path}
        inputs.update(path.resolve() for path in (args.packet_file, args.vpn_packet_file) if path)
        outputs = {args.output.with_suffix(suffix).resolve() for suffix in (".csv", ".html", ".json")}
        if outputs & inputs or any(output.parent in capture_dirs for output in outputs):
            raise ReportDataError("Report output would overwrite a diagnostic input")
        rows, inventories = [], []
        for source, mode, capture_path, override, packet_file in groups:
            capture = Capture(capture_path, packet_file) if capture_path else None
            rows.extend(assess(row, capture, override, args.clock_tolerance, (22, *args.ssh_port))
                        for row in probes(source, mode))
            if args.sanitized:
                continue
            for base, filename in ((source.parent, "client.txt"), (capture_path, "server.txt")):
                if base and (base / filename).is_file():
                    inventories.append((f"{mode or 'Primary'} {filename}",
                                        read_text(base / filename, 4 * 1024 * 1024)))
        if args.sanitized:
            rows = list(sanitize(rows, utc))
        args.output.parent.mkdir(parents=True, exist_ok=True)
        fields = list(dict.fromkeys(key for row in rows for key in row))

        def write_csv(stream):
            writer = csv.DictWriter(stream, fieldnames=fields)
            writer.writeheader()
            writer.writerows({key: csv_value(value) for key, value in row.items()} for row in rows)

        write_report(args.output.with_suffix(".json"), lambda stream: json.dump(
            {"sanitized": args.sanitized, "summary": summary(rows), "probes": rows},
            stream, ensure_ascii=False, indent=2))
        write_report(args.output.with_suffix(".html"), lambda stream: stream.write(
            render(rows, inventories, args.sanitized)))
        write_report(args.output.with_suffix(".csv"), write_csv, encoding="utf-8-sig")
    except (OSError, ValueError, csv.Error, OverflowError, RuntimeError) as error:
        if isinstance(error, ReportDataError):
            parser.exit(2, f"NetPulse report: {error}\n")
        if isinstance(error, OSError):
            name = Path(error.filename).name if error.filename else "report data"
            parser.exit(2, f"NetPulse report: {name}: file operation failed ({error.errno})\n")
        parser.exit(2, f"NetPulse report: invalid or unsupported report data ({type(error).__name__})\n")
    print(f"NetPulse report written to {args.output.with_suffix('.html')}")


if __name__ == "__main__":
    if os.name == "posix":
        os.umask(0o077)
    main()
