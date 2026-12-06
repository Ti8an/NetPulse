"""Run bounded parallel TCP connection checks via the system route."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import csv
from datetime import datetime, timezone
import errno
import ipaddress
import os
from pathlib import Path
import socket
import time

if __package__:
    from .config import LOCAL_CONFIG, VERSION, load_config, target_address
else:
    from config import LOCAL_CONFIG, VERSION, load_config, target_address

FIELDS = ["UTC", "Target", "Port", "Protocol", "Status", "Ms", "GeoIP",
          "Source", "LocalEndpoint", "Mode", "Attempt", "Detail"]
EXAMPLES = tuple(map(ipaddress.ip_network, ("192.0.2.0/24", "198.51.100.0/24",
                                          "203.0.113.0/24", "2001:db8::/32")))


def check_connection(family, address, port, timeout, mode, attempt):
    started = datetime.now(timezone.utc).isoformat()
    timer = time.monotonic()
    host, _, flow, scope = address if family == socket.AF_INET6 else (*address, 0, 0)
    endpoint = (host, port, flow, scope) if family == socket.AF_INET6 else (host, port)
    status, source, local, detail = "ERROR", "", "", ""
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.bind(("::", 0) if family == socket.AF_INET6 else ("0.0.0.0", 0))
            sock.connect(endpoint)
            source, source_port = sock.getsockname()[:2]
            local = f"[{source}]:{source_port}" if family == socket.AF_INET6 else f"{source}:{source_port}"
            status = "OPEN"
    except TimeoutError:
        status = "TIMEOUT"
    except ConnectionRefusedError:
        status = "REFUSED"
    except OSError as error:
        status = {errno.ENETUNREACH: "UNREACHABLE", errno.EHOSTUNREACH: "UNREACHABLE",
                  errno.EACCES: "ACCESS_DENIED", errno.ECONNRESET: "RESET"}.get(error.errno, "ERROR")
        detail = f"socket error {error.errno}"
    return dict(UTC=started, Target=host, Port=port, Protocol="TCP", Status=status,
                Ms=round((time.monotonic() - timer) * 1000), GeoIP="", Source=source,
                LocalEndpoint=local, Mode=mode, Attempt=attempt, Detail=detail)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=f"NetPulse {VERSION}")
    parser.add_argument("--config", type=Path)
    parser.add_argument("--target")
    parser.add_argument("--ports", nargs="+", type=int)
    parser.add_argument("--timeout-ms", type=int)
    parser.add_argument("--attempts", type=int)
    parser.add_argument("--interval-seconds", type=int)
    parser.add_argument("--duration-seconds", type=int, default=3600,
                        help="Maximum time after DNS resolution, including worker queueing")
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--mode", choices=["DIRECT", "VPN", "UNSPECIFIED"], default="UNSPECIFIED")
    parser.add_argument("-o", "--output", type=Path)
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config or LOCAL_CONFIG) if (
            args.config or not args.target or LOCAL_CONFIG.is_file()) else {}
        network = config.get("network", {})
        target = target_address(args.target if args.target is not None else network["target"])
        ports = args.ports if args.ports is not None else network.get("tcp_ports", [443])
        timeout_ms = args.timeout_ms if args.timeout_ms is not None else network.get("timeout_ms", 2500)
        attempts = args.attempts if args.attempts is not None else network.get("attempts", 2)
        interval = args.interval_seconds if args.interval_seconds is not None else network.get("interval_seconds", 0)
        if not (1 <= len(ports) <= 128 and all(1 <= port <= 65535 for port in ports)
                and 500 <= timeout_ms <= 15000 and 1 <= attempts <= 100 and 0 <= interval <= 3600
                and 1 <= args.workers <= 32 and 1 <= args.duration_seconds <= 86400):
            raise ValueError("Invalid probe limits")
        addresses = list(dict.fromkeys((family, address) for family, _, _, _, address in
                                       socket.getaddrinfo(target, 0, type=socket.SOCK_STREAM)))
        if not 1 <= len(addresses) <= 16 or len(addresses) * len(set(ports)) * attempts > 4096:
            raise ValueError("Use 1..16 target addresses and at most 4096 connection attempts")
        if any(ipaddress.ip_address(address[0]) in network for _, address in addresses for network in EXAMPLES):
            raise ValueError("Replace the documentation address with an authorized diagnostic target")
        session = "client-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
        output = args.output or Path(config.get("output_directory", "results")) / session / "probes.csv"
        output.parent.mkdir(parents=True, exist_ok=True)
        deadline = time.monotonic() + args.duration_seconds

        def run(job):
            family, address, port, attempt = job
            left = deadline - time.monotonic()
            if left <= 0:
                return None
            return check_connection(family, address, port, min(left, timeout_ms / 1000), args.mode, attempt)

        with output.open("x", encoding="utf-8-sig", newline="") as stream, ThreadPoolExecutor(
                max_workers=args.workers) as pool:
            writer = csv.DictWriter(stream, fieldnames=FIELDS)
            writer.writeheader()
            timed_out = False
            for attempt in range(1, attempts + 1):
                jobs = ((family, address, port, attempt) for family, address in addresses
                        for port in dict.fromkeys(ports))
                for row in pool.map(run, jobs):
                    if row is None:
                        timed_out = True
                        break
                    writer.writerow(row)
                    print(f"{row['UTC']} INFO NetPulse/tcp session={session} mode={args.mode} "
                          f"port={row['Port']} status={row['Status']} duration_ms={row['Ms']}")
                stream.flush()
                if timed_out or time.monotonic() >= deadline:
                    break
                if interval and attempt < attempts:
                    time.sleep(max(0, min(interval, deadline - time.monotonic())))
            if timed_out:
                print(f"{datetime.now(timezone.utc).isoformat()} WARNING NetPulse/tcp session={session} "
                      "monitoring deadline reached")
        print(f"NetPulse probe CSV: {output}")
    except (OSError, ValueError) as error:
        parser.exit(2, f"NetPulse TCP: {error}\n")


if __name__ == "__main__":
    if os.name == "posix":
        os.umask(0o077)
    main()
