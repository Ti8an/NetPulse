#!/usr/bin/env bash
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd) || exit 1
if [[ ${1:-} == probe ]]; then
    shift
    exec python3 "$root/core/netpulse/probe.py" "$@"
fi
if [[ ${1:-} == -h || ${1:-} == --help ]]; then
    echo 'NetPulse Linux client: probe [OPTIONS] (run bash linux.sh probe --help)'
fi
exec bash "$root/server/linux/linux.sh" "$@"
