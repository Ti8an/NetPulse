"""Validate local configuration without issuing network requests."""
import argparse
import ipaddress
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
LOCAL_CONFIG = ROOT / "config" / "config.json"
VERSION = (ROOT / "VERSION").read_text(encoding="ascii").strip()


def target_address(value):
    if not isinstance(value, str) or not value or len(value) > 253:
        raise ValueError("Invalid target address")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        labels = value.removesuffix(".").split(".")
        if all(label.isdecimal() for label in labels) or not all(
            re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
            for label in labels
        ):
            raise ValueError("Invalid target IP or hostname") from None
    return value


def validate(value, schema, field="config"):
    kind = schema["type"]
    expected = {"object": dict, "array": list, "string": str, "integer": int}[kind]
    if type(value) is not expected:
        raise ValueError(f"{field} must be {kind}")
    if kind == "object":
        properties = schema["properties"]
        if set(value) != set(properties):
            raise ValueError(f"{field} has missing or unknown fields")
        for key, child in value.items():
            validate(child, properties[key], f"{field}.{key}")
    elif kind == "array":
        if not schema.get("minItems", 0) <= len(value) <= schema["maxItems"]:
            raise ValueError(f"{field} has an invalid number of entries")
        for child in value:
            validate(child, schema["items"], field)
        if len(set(value)) != len(value):
            raise ValueError(f"{field} contains duplicate entries")
    elif kind == "integer":
        if not schema["minimum"] <= value <= schema["maximum"]:
            raise ValueError(f"{field} is outside the allowed range")
    else:
        if not value or len(value) > schema["maxLength"] or any(ord(c) < 32 for c in value):
            raise ValueError(f"{field} has an invalid string value")
        if "pattern" in schema and not re.fullmatch(schema["pattern"], value):
            raise ValueError(f"{field} has an invalid string value")


def load_config(path=LOCAL_CONFIG):
    path = Path(path)
    try:
        with path.open("rb") as stream:
            raw = stream.read(65537)
        if len(raw) > 65536:
            raise ValueError("Configuration exceeds 64 KiB")
        value = json.loads(raw.decode("utf-8-sig"))
    except FileNotFoundError:
        raise ValueError("Copy config/config.example.json to config/config.json and set your authorized target.") from None
    schema = json.loads((ROOT / "config/config.schema.json").read_text(encoding="utf-8"))
    validate(value, schema)
    target_address(value["network"]["target"])
    for client in value["server"]["allowed_clients"]:
        try:
            if "%" in client:
                raise ValueError
            address = ipaddress.ip_address(client)
            if address.is_unspecified or address.is_multicast:
                raise ValueError
        except ValueError:
            raise ValueError("server.allowed_clients must contain unscoped IP addresses") from None
    output = Path(value["output_directory"])
    if not output.is_absolute():
        output = ROOT / output
    output = output.resolve()
    if output.exists() and not output.is_dir():
        raise ValueError("output_directory must be a directory")
    value["output_directory"] = str(output)
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=f"NetPulse {VERSION}")
    parser.add_argument("--config", type=Path, default=LOCAL_CONFIG)
    parser.add_argument("--server", action="store_true", help="Print settings for the Linux launcher")
    args = parser.parse_args()
    try:
        config = load_config(args.config)
        if args.server:
            server = config["server"]
            capture = config["capture"]
            if len(server["allowed_clients"]) != 1:
                raise ValueError("Configured capture requires exactly one allowed client. Use explicit arguments for a separate session.")
            print(server["allowed_clients"][0], server["capture_seconds"],
                  ",".join(map(str, config["network"]["tcp_ports"])),
                  capture["interface"], capture["snaplen"], capture["max_file_size_mb"],
                  config["output_directory"], sep="\n")
        else:
            print(json.dumps(config, ensure_ascii=True))
    except (OSError, ValueError) as error:
        print(f"NetPulse: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
