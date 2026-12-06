"""Check the staged tree and reachable Git objects without printing matched data."""
import argparse
import ipaddress
from pathlib import PurePosixPath
import re
import subprocess
import sys

BAD_PATH = re.compile(
    r"(?i)(^|/)(?:\.idea|\.codex|\.aws|\.ssh|\.agents|secrets|credentials|captures|results|logs|backups?|"
    r"(?:client|server|direct|vpn|dpi-direct|dpi-vpn|dpi-server)-20[^/]*)(?:/|$)"
    r"|(?:^|/)(?:config/config\.json|client\.json|probes\.csv|paths\.csv|"
    r"\.env(?!\.example)(?:\.[^/]+)?|id_(?:rsa|ed25519)[^/]*|secrets\.json|credentials\.json)$"
    r"|\.(?:pcap(?:ng)?(?:\.[^/]*)?|cap|etl(?:\.[^/]*)?|log|key|pem|pfx|p12|ovpn|har|zip|rar|7z|gz|kdbx)$"
)
RULES = {
    "private key": re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----"),
    "access token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|"
                               r"AKIA[A-Z0-9]{16}|xox[baprs]-[A-Za-z0-9-]{15,})\b"),
    "VPN credentials": re.compile(r"(?im)(?:vless|vmess|trojan|ss)://[^\s]+|^\s*(?:PrivateKey|PresharedKey)\s*=\s*[A-Za-z0-9+/=]{32,}"),
    "credentials in URL": re.compile(r"https?://[^/\s:@]+:[^/\s@]+@"),
    "local user path": re.compile(r"(?i)(?:[A-Z]:[\\/](?:Users|Documents and Settings)[\\/]|/home/)[\w.-]+[\\/]"),
}
BINARY_SIGNATURES = (b"PK\x03\x04", b"\x0a\x0d\x0d\x0a", b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4")
HARDWARE = re.compile(r"(?i)(?<![\w:])(?:[0-9a-f]{2}:){5}[0-9a-f]{2}(?![\w:])")
IPV6 = re.compile(r"(?i)(?<![\w:])(?:[0-9a-f]{0,4}:){2,}[0-9a-f]{0,4}(?![\w:])")
SAFE_IPV6 = tuple(map(ipaddress.ip_network, ("2001:db8::/32", "::/127", "8000::/128")))
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
SAFE_IPV4 = tuple(map(ipaddress.ip_network, (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "127.0.0.0/8",
    "0.0.0.0/32", "128.0.0.0/32", "255.255.255.255/32",
)))


def git(*args):
    return subprocess.check_output(["git", *args])


def findings(path, data):
    if BAD_PATH.search(path):
        yield "diagnostic or private path"
    if data.startswith(BINARY_SIGNATURES) or b"\x00" in data:
        yield "binary file outside the release allowance"
        return
    try:
        body = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        yield "non-UTF-8 file outside the release allowance"
        return
    for title, rule in RULES.items():
        if rule.search(body):
            yield title
    if PurePosixPath(path).name == "check_repository.py":
        return
    if HARDWARE.search(body):
        yield "MAC address"
    for value in IPV6.findall(body):
        try:
            address = ipaddress.IPv6Address(value)
        except ValueError:
            continue
        if not any(address in network for network in SAFE_IPV6):
            yield "non-example IPv6 address"
            break
    for value in IPV4.findall(body):
        try:
            address = ipaddress.IPv4Address(value)
        except ValueError:
            continue
        if not any(address in network for network in SAFE_IPV4):
            yield "non-example IPv4 address"
            return


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--history", action="store_true")
    args = parser.parse_args()
    paths = git("ls-files", "-z").decode("utf-8").split("\0")
    entries = [(path, f":{path}") for path in paths if path]
    if args.history:
        objects = git("rev-list", "--objects", "--all", "--reflog").decode("utf-8").splitlines()
        for line in objects:
            object_id, _, name = line.partition(" ")
            if name and git("cat-file", "-t", object_id).strip() == b"blob":
                entries.append((name, object_id))
    problems = 0
    for path, ref in entries:
        for problem in findings(path, git("cat-file", "blob", ref)):
            print(f"{path}: {problem}", file=sys.stderr)
            problems += 1
    print(f"Checked {len(entries)} staged or historical paths; {problems} findings.")
    return int(bool(problems))


if __name__ == "__main__":
    sys.exit(main())
