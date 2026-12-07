# NetPulse

Feel the pulse of your network. · [Русский](README_RU.md) · [Version](VERSION)

## Project Overview

NetPulse compares connection observations from a client and a server. It helps investigate unreachable services, unstable TCP connections and differences between direct and VPN routes on networks you are authorized to test.

## Features

- Windows read-only inventory for adapters, IPv4/IPv6, routes, DNS, proxies, firewall and built-in VPN.
- Linux read-only inventory for routes, DNS, listeners and available firewall tools.
- Interface-constrained Windows TCP probes and parallel system-route TCP monitoring on Windows and Linux.
- Optional per-interface external IP, country and provider lookup on Windows.
- Scoped Linux capture, offline packet correlation and HTML, JSON and CSV reports.

## Architecture

```mermaid
flowchart LR
  A[Windows interface-bound client] --> C[Client probe CSV]
  B[Parallel Python TCP monitor] --> C
  D[Linux server capture] --> E[Capture metadata and packets]
  C --> F[Offline correlation]
  E --> F
  F --> G[HTML, JSON and CSV]
```

The Windows launcher is in `client/windows`, the server entry point in `server/linux`, and the Python implementation in `core/netpulse`. Root `start.bat`, `linux.sh` and `compare.py` forward to those implementations.

## Supported Platforms

Windows 10/11 with Windows PowerShell 5.1 and Linux with Bash. The Python monitor and report run on both platforms.

## System Requirements

Python 3.11 or newer. Linux capture needs tcpdump, GNU timeout and capture permissions. Optional PCAP and PCAPNG analysis needs TShark. Detached operation below requires systemd. Read-only inventory may show partial results when platform tools or privileges are missing.

## Installation

Clone or extract the source. Run the scripts from the checkout using the paths below. Runtime Python code uses the standard library. Install optional system tools on the machine that will use them.

## Quick Start

Follow the [Windows and Linux deployment guide](docs/deployment.md) for a complete DIRECT/VPN walkthrough.

Validate the example and copy it to `config/config.json`. Replace the documentation target with a system you are authorized to diagnose.

```text
python core/netpulse/config.py --config config/config.example.json
python core/netpulse/probe.py --target 203.0.113.10 --ports 443 8443 --mode DIRECT
```

The second command illustrates the syntax and refuses the documentation address. On Linux, use `python3` if that is the installed executable.

## Configuration

The ignored `config/config.json` holds the target, ports, attempts, timeout, interval, capture interface, snap length, capture limit and output directory. Set exactly one server-facing client IP for configured capture. Override client options on the command line. Relative paths in JSON resolve from the checkout root. The [JSON schema](config/config.schema.json) describes the configuration shape and bounds.

## Windows Client

```powershell
.\start.bat -Target 203.0.113.10 -Ports 443,8443 -Mode DIRECT
```

Replace the example address before running. Select a source interface interactively or use `-All`. Use `-Config` for a different configuration, `-IntervalSeconds` for repeat spacing and `-LogLevel` for verbosity. Add `-Geo` only if you want to send an HTTPS request to `ipinfo.io` over the selected path. Approximate country and provider come from that service. Test target DNS and ICMP use system routing.

## Linux-to-Linux TCP checks

On the destination Linux host, start a capture for the client IP as seen by
the server. Set `CLIENT_IP` to that address on the server and reporting
machine. Set `SERVER_IP` to the destination address on the client.

```bash
sudo bash linux.sh capture "$CLIENT_IP" 60 443,8443
```

Wait at least two seconds after tcpdump starts listening, then run the TCP
checks on the client Linux host. Keep both hosts' clocks synchronized.

```bash
bash linux.sh probe --target "$SERVER_IP" --ports 443 8443 --mode DIRECT --duration-seconds 30 -o results/linux-direct.csv
```

Copy the server capture directory to the reporting machine after the capture
finishes. Use its actual path in the report command.

```bash
python3 compare.py results/linux-direct.csv /path/to/server-capture --source-ip "$CLIENT_IP" -o results/linux-report.csv
```

The client uses the system route. To compare with VPN, repeat with the VPN
connected, set `--mode VPN`, and write to a different CSV. Use a separate capture
with the client IP visible over the VPN, then pass both runs to `compare.py`
using `--vpn`, `--vpn-capture`, and `--vpn-source-ip`.

## Linux Server

```bash
bash linux.sh snapshot
sudo bash linux.sh capture 198.51.100.9 180 443,8443
# Or use the validated local configuration:
sudo bash linux.sh capture
```

Replace the capture address with the client's actual server-facing address. Capture creates a private session directory and requires an explicit peer. `NETPULSE_OUTPUT_DIR` selects its parent and `NETPULSE_LOG_LEVEL` controls verbosity.

## Autonomous Diagnostics

From an authorized Linux session, use systemd to manage a transient unit. Run from the checkout, configure the peer and ports first, and make sure the unit name is available.

```bash
sudo systemd-run --unit=netpulse --property=RuntimeMaxSec=76min \
  --property=TimeoutStopSec=10s --property=UMask=0077 \
  --working-directory="$PWD" /usr/bin/bash "$PWD/linux.sh" capture
sudo systemctl status netpulse.service
sudo journalctl -u netpulse.service -n 30
# Only for the unit created above, if you need to stop early:
sudo systemctl stop netpulse.service
```

Find the private session directory in the journal and check that `capture-stderr.txt` contains the listening message before closing SSH. Disconnect VPN and take the DIRECT measurements. Reconnect VPN and repeat with a separate capture if the server-facing address changed. Retrieve the output over your authorized administration path.

## Packet Capture

The default Linux capture is decoded tcpdump metadata. To capture binary PCAP explicitly, set both `NETPULSE_CAPTURE_FORMAT=pcap` and `NETPULSE_ALLOW_PCAP=1` in the capture process environment, or add `--setenv=NETPULSE_CAPTURE_FORMAT=pcap --setenv=NETPULSE_ALLOW_PCAP=1` to the transient unit command. Limited snapshots can still include application bytes. The file limit applies per capture file. A hard exit or a missing completion marker leaves quality unverified.

Use `--packet-file` for a local PCAP or PCAPNG with matching capture metadata and `--vpn-packet-file` with `--vpn-capture` for a second import. Imported captures have unverified completeness. Automatic Windows Pktmon capture is planned.

## TCP Session Analysis

The correlator uses UTC, reported capture coverage, client-facing addresses, tested ports and observed NAT-side endpoints. It checks TCP sequence/acknowledgment relationships where available and reports observed SYN, SYN-ACK, ACK, RST, FIN and repeated SYNs. A client-side source port can differ after NAT. Group capture by diagnostic target and keep administrative SSH outside the diagnostic window or outside the tested port list.

## VPN Comparison

Run the same ports and settings in DIRECT and VPN mode on a comparable schedule. Use the same target, separate probe CSVs and a verified server-facing address per route. Compare availability and latency in the timeline and inspect routes and external IPs through the recorded inventory and probe columns.

## Controlled Network Experiments

The experimental UDP echo binds one address and accepts bounded, token-authenticated messages from one specified client. Use a dedicated free port. Set `NETPULSE_ECHO_TOKEN` locally for both processes, set `NETPULSE_ALLOW_UDP_ECHO=1` on Linux, and pass `-ConfirmUdpEcho` on Windows. The Linux positional token argument has been removed. Keep the token out of command history and restrict access to the authorized network. HTTP/TLS filtering experiments are planned.

## HTML Reports

```bash
python compare.py direct-probes.csv direct-server --source-ip 198.51.100.9 \
  --vpn vpn-probes.csv --vpn-capture vpn-server --vpn-source-ip 192.0.2.9 \
  -o results/session/combined.csv
```

Use actual session paths and addresses. Omit the server capture arguments to report client observations alone. The three exports share the output basename. Add `--sanitized` and choose a separate basename when preparing files for sharing. The HTML embeds its styles and escapes diagnostic text. Confidence labels distinguish Confirmed, Likely, Possible, Inconclusive and Not tested. Current heuristics use Confirmed for client outcomes and Possible for scoped candidates. Likely requires independent evidence.

## Troubleshooting

If capture is empty, confirm the interface, peer address, ports, UTC clock and capture readiness. Check the capture stderr and exit marker for missing privileges, packet drops, file limits or low disk space. Explicit interface binding failures appear in the Windows log. If your environment restricts script execution, use its approved procedure.

## Known Limitations

TCP timeouts and DIRECT/VPN differences have multiple possible causes. Text correlation is heuristic, including behind shared NAT. The report cannot infer an exact loss point from one observation point. DNS resolution uses the operating system resolver and can outlast the monitor's TCP deadline. GeoIP may differ from the address seen by the target. Linux has system-route probes and snapshot inventory. Windows has interface-constrained probes and richer inventory. TShark imports are bounded to 500,000 input packets and 60 seconds.

## Security and Privacy

NetPulse reads configuration and diagnostics without changing firewall, SSH, VPN, routes, DNS or existing services. Reports, captures and inventory may reveal private details. Store them in a restricted directory and review before sharing. External IP lookup is opt-in. Reports and captures stay local until you move them. See [SECURITY.md](SECURITY.md) and [PRIVACY.md](PRIVACY.md).

## Roadmap

See [planned releases](docs/roadmap.md) and [repository metadata](docs/github.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

[MIT license template](LICENSE). The copyright holder and year must be confirmed before publication. External tools are used as installed executables and are distributed separately.
