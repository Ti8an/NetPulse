"""Short-lived UDP reachability responder for one explicitly allowed IP."""
import argparse
import hmac
import ipaddress
import os
import re
import socket
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bind", type=ipaddress.ip_address)
    parser.add_argument("port", type=int)
    parser.add_argument("client", type=ipaddress.ip_address)
    parser.add_argument("seconds", type=int)
    args = parser.parse_args()
    token = os.environ.get("NETPULSE_ECHO_TOKEN", "")
    if os.environ.get("NETPULSE_ALLOW_UDP_ECHO") != "1":
        parser.error("Set NETPULSE_ALLOW_UDP_ECHO=1 to authorize this experiment")
    if (args.bind.version != args.client.version or not 1 <= args.port <= 65535
            or not 1 <= args.seconds <= 3600 or args.client.is_unspecified
            or args.client.is_multicast or args.bind.is_multicast
            or "%" in str(args.bind) or "%" in str(args.client) or not re.fullmatch(r"[A-Za-z0-9_-]{16,64}", token)):
        parser.error("Use a valid bind address, explicit client, port, time limit and NETPULSE_ECHO_TOKEN")
    family = socket.AF_INET if args.bind.version == 4 else socket.AF_INET6
    prefix = f"NETPULSE1:{token}:".encode()
    count = received = 0
    next_reply = 0.0
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        if family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            sock.bind((str(args.bind), args.port))
        except OSError as error:
            parser.exit(2, f"NetPulse UDP: bind failed (socket error {error.errno})\n")
        print("NetPulse UDP responder ready", flush=True)
        end = time.monotonic() + args.seconds
        while time.monotonic() < end and count < 4096 and received < 16384:
            sock.settimeout(max(0.001, min(0.5, end - time.monotonic())))
            try:
                data, peer = sock.recvfrom(512)
            except TimeoutError:
                continue
            received += 1
            now = time.monotonic()
            if (now >= next_reply and ipaddress.ip_address(peer[0]) == args.client and len(data) == len(prefix) + 32
                    and hmac.compare_digest(data[:len(prefix)], prefix)
                    and re.fullmatch(b"[0-9a-f]{32}", data[len(prefix):])):
                sock.sendto(data, peer)
                count += 1
                next_reply = now + 0.02
        print(f"NetPulse UDP responder finished, confirmed={count}", flush=True)


if __name__ == "__main__":
    main()
