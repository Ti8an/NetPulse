# Deploy NetPulse on Windows and Linux

[Русский](deployment_RU.md) · [Project README](../README.md)

This walkthrough runs one Windows client against a Linux server, compares DIRECT and VPN probes, and produces a report on Windows. Use only a server and network you are authorized to diagnose. The Windows target is the **server address**. Linux capture takes the **client address as seen by the server**, which can differ between routes because of NAT.

## 1. Prepare both machines

Copy the complete checkout or source archive to each machine. The examples use `C:\Tools\NetPulse` on Windows and `~/NetPulse` on Linux. Use a private, writable directory and keep the source tree structure intact.

Windows needs Python 3.11+ on PATH and Windows PowerShell 5.1. Open a PowerShell console. Linux needs Python 3.11+, Bash, tcpdump and GNU timeout. The background example also uses systemd and sudo privileges for capture. From the Linux checkout, check the installed tools:

```bash
cd ~/NetPulse
python3 --version
command -v bash tcpdump timeout systemd-run
python3 core/netpulse/config.py --config config/config.example.json
bash linux.sh --help
```

Check that both clocks are synchronized and that the ports belong to services you intend to inspect. This example uses TCP 443 and 8443. Change the list on **both machines** if needed. NetPulse tests the existing listeners, so a refused connection may be a valid result.

## 2. Start the server captures

Find the DIRECT and VPN client addresses using records from your authorized server or network. A GeoIP service may see a different address. The example creates two transient units so both capture windows can start before you close SSH. It uses direct command-line arguments and does not require a Linux `config/config.json`.

```bash
cd ~/NetPulse
repo=$(pwd -P)
mkdir -p "$repo/results"
read -r -p 'Client IP seen by the server on DIRECT: ' direct_ip
read -r -p 'Client IP seen by the server on VPN: ' vpn_ip

for mode in direct vpn; do
    peer=$direct_ip
    if [[ $mode == vpn ]]; then peer=$vpn_ip; fi
    sudo systemd-run --unit="netpulse-$mode" \
      --property=RuntimeMaxSec=16min --property=TimeoutStopSec=10s \
      --setenv="NETPULSE_OUT=$repo/results/$mode-server" \
      --working-directory="$repo" /usr/bin/bash "$repo/linux.sh" capture "$peer" 900 443,8443
done
```

Each output directory must be new. For a repeat run, use fresh directory and unit names, or move the completed directories to your private archive first. Capture covers 15 minutes from startup. Check readiness before closing SSH:

```bash
sudo systemctl status netpulse-direct.service netpulse-vpn.service
sudo grep -H 'listening on' results/direct-server/capture-stderr.txt results/vpn-server/capture-stderr.txt
```

Both stderr files should show `listening on`. For a foreground-only trial, run `sudo bash linux.sh capture` after copying the example to `config/config.json` and setting `server.allowed_clients` to an array with one verified client IP. That mode reads ports, duration and capture limits from the same file. The two-unit command uses the explicit peer, duration and ports with the default capture limits.

## 3. Run Windows probes over DIRECT and VPN

Close the managing SSH session, disconnect VPN and run this in Windows PowerShell. Select the intended source interface when prompted. Keep the port list and target identical for the second run.

```powershell
cd 'C:\Tools\NetPulse'
python --version
python .\core\netpulse\config.py --config .\config\config.example.json

$server = Read-Host 'Authorized server IP or hostname'
.\start.bat -Target "$server" -Ports "443,8443" -TimeoutMs 2500 -Attempts 3 -IntervalSeconds 2 -Mode DIRECT
```

Reconnect VPN. Run the matching probe and select the VPN interface:

```powershell
.\start.bat -Target "$server" -Ports "443,8443" -TimeoutMs 2500 -Attempts 3 -IntervalSeconds 2 -Mode VPN
```

Record the two session directories printed by the client. Each contains `probes.csv`. The library also supports using a local config. Copy `config/config.example.json` to `config/config.json`, set `network.target` and the ports, validate with `python .\core\netpulse\config.py`, and run `.\start.bat -Mode DIRECT`.

## 4. Collect capture results

Reconnect to the server through your approved administration path. Let the captures finish so tcpdump can write its counters. Open a shell in the checkout. The two exit markers should contain `0` or `124` after a normal run. Check stderr for kernel drops and capture errors.

```bash
cd ~/NetPulse
repo=$(pwd -P)
sudo journalctl -u netpulse-direct.service -u netpulse-vpn.service -n 40 --no-pager
sudo cat results/{direct,vpn}-server/capture-exit.txt
sudo tail -n 5 results/{direct,vpn}-server/capture-stderr.txt
```

If you need to stop early, run `sudo systemctl stop netpulse-direct.service netpulse-vpn.service` for the units created above. Early termination can leave capture quality unverified.

Create a private archive readable by your SSH account, leaving the capture directories private:

```bash
umask 077
export_dir=$(mktemp -d)
sudo tar -czf - -C "$repo/results" direct-server vpn-server > "$export_dir/netpulse-captures.tar.gz"
printf '%s\n' "$export_dir/netpulse-captures.tar.gz"
```

On Windows, run from the checkout. Use the SSH destination and server archive path printed above:

```powershell
New-Item -ItemType Directory -Force .\results\import | Out-Null
$sshHost = Read-Host 'SSH destination, user@host or SSH alias'
$remoteArchive = Read-Host 'Archive path printed on the server'
scp "${sshHost}:$remoteArchive" .\results\import\
tar -xzf .\results\import\netpulse-captures.tar.gz -C .\results\import
```

## 5. Build the offline report

```powershell
$directCsv = Read-Host 'Full path to DIRECT probes.csv'
$vpnCsv = Read-Host 'Full path to VPN probes.csv'
$directIp = Read-Host 'Client IP seen by the server on DIRECT'
$vpnIp = Read-Host 'Client IP seen by the server on VPN'

python .\compare.py "$directCsv" .\results\import\direct-server --source-ip "$directIp" --vpn "$vpnCsv" --vpn-capture .\results\import\vpn-server --vpn-source-ip "$vpnIp" -o .\results\comparison\combined.csv
if ($LASTEXITCODE -eq 0) { Invoke-Item .\results\comparison\combined.html }
```

The output contains `combined.html`, `combined.json` and `combined.csv`. If you only have Windows results, omit the capture directories and source IP arguments: `python .\compare.py "$directCsv" --vpn "$vpnCsv" -o .\results\comparison\combined.csv`.

If correlation is empty, check the client-facing peer IP, selected route, port list, UTC window and drop counters. A timeout or a difference between the two runs has several possible causes. Keep the captures, archive and report private unless reviewed for sharing.
