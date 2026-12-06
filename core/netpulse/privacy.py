"""Build a sharing export from a strict allowlist of diagnostic fields."""
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address

STATUSES = {
    "OPEN", "REFUSED", "RESET", "TIMEOUT", "UNREACHABLE", "ACCESS_DENIED", "ERROR",
    "LOCAL_BIND_ERROR", "LOCAL_ADDRESS_ERROR", "UDP_CONFIRMED", "UDP_NO_REPLY",
    "UDP_UNEXPECTED_REPLY",
}
CONTEXT = {"DIRECT", "VPN", "UNSPECIFIED"}
COUNTS = ("Inbound", "Outbound", "SYN", "SYN_ACK", "ACK", "RST", "FIN", "SYN_retransmissions")


def sanitize(rows, parse_time):
    peers = {}
    anchor = min(parse_time(row["UTC"]) for row in rows)
    epoch = datetime(2000, 1, 1, tzinfo=timezone.utc)

    def nickname(value):
        try:
            address = ip_address(value.split("%", 1)[0])
        except ValueError:
            return ""
        return peers.setdefault(address, f"IP-{len(peers) + 1}")

    for row in rows:
        mode = row["Mode"]
        status = row["Status"]
        relative = round((parse_time(row["UTC"]) - anchor).total_seconds())
        yield {
            "UTC": (epoch + timedelta(seconds=relative)).isoformat(),
            "Mode": mode if mode in CONTEXT else "UNSPECIFIED",
            "Source": nickname(row.get("Source", "")),
            "Target": nickname(row["Target"]),
            "GeoIP": nickname(row["GeoIP"]),
            "Port": row["Port"],
            "Protocol": row["Protocol"],
            "Status": status if status in STATUSES else "OTHER",
            "Ms": row["Ms"],
            **{key: row[key] for key in ("Confidence", "Assessment", "Correlation", "CaptureHealth", *COUNTS)},
        }
