#!/usr/bin/env bash
set -u -o pipefail
umask 077

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd) || exit 1
mode=${1:-snapshot}
if (($#)); then shift; fi

usage() {
    echo 'NetPulse Linux: snapshot | capture [CLIENT_IP SECONDS PORTS_CSV] | udp-echo BIND_IP PORT CLIENT_IP SECONDS'
    echo 'For configured capture copy config/config.example.json to config/config.json; an explicit client is required.'
}

parent=${NETPULSE_OUTPUT_DIR:-"$root/results"}
interface=any
snaplen=96
max_mb=16
case "$mode" in
    snapshot) (($# == 0)) || { usage; exit 2; };;
    capture)
        if (($# == 0)); then
            settings=$(python3 "$root/core/netpulse/config.py" --config "${NETPULSE_CONFIG:-$root/config/config.json}" --server) || exit 2
            mapfile -t config <<< "$settings"
            set -- "${config[0]}" "${config[1]}" "${config[2]}"
            interface=${config[3]}
            snaplen=${config[4]}
            max_mb=${config[5]}
            parent=${NETPULSE_OUTPUT_DIR:-"${config[6]}"}
        fi
        (($# == 3)) || { usage; exit 2; }
        format=${NETPULSE_CAPTURE_FORMAT:-text}
        case "$format" in
            text) capture_name=capture.txt; capture_args=(-S -tttt -l);;
            pcap)
                [[ ${NETPULSE_ALLOW_PCAP:-0} == 1 ]] || { echo 'Set NETPULSE_ALLOW_PCAP=1 to authorize binary packet capture' >&2; exit 2; }
                capture_name=capture.pcap
                capture_args=(-U -w -)
                ;;
            *) echo 'NETPULSE_CAPTURE_FORMAT must be text or pcap' >&2; exit 2;;
        esac
        client=$1
        seconds=$2
        ports=$3
        for program in tcpdump timeout python3; do
            command -v "$program" >/dev/null || { echo "Required tool missing: $program" >&2; exit 2; }
        done
        client=$(python3 -c '
import ipaddress, sys
try:
    address = ipaddress.ip_address(sys.argv[1])
    if address.is_unspecified or address.is_multicast or "%" in sys.argv[1]:
        raise ValueError
except ValueError:
    sys.exit("Specify a single unicast, unscoped client IP")
print(address)
' "$client") || exit 2
        [[ $seconds =~ ^[0-9]{1,4}$ ]] && ((10#$seconds >= 1 && 10#$seconds <= 4500)) || exit 2
        seconds=$((10#$seconds))
        [[ $ports =~ ^[0-9]{1,5}(,[0-9]{1,5})*$ ]] || exit 2
        IFS=, read -ra pp <<< "$ports"
        ((${#pp[@]} <= 128)) || exit 2
        filter=''
        for p in "${pp[@]}"; do
            ((10#$p >= 1 && 10#$p <= 65535)) || exit 2
            filter+="${filter:+ or }port $((10#$p))"
        done
        ;;
    udp-echo)
        (($# == 4)) || { usage; exit 2; }
        [[ ${NETPULSE_ALLOW_UDP_ECHO:-0} == 1 ]] || { echo 'Set NETPULSE_ALLOW_UDP_ECHO=1 to enable the experimental responder' >&2; exit 2; }
        ;;
    -h|--help) usage; exit 0;;
    *) usage; exit 2;;
esac

if [[ -n ${NETPULSE_OUT:-${NETDIAG_OUT:-}} ]]; then
    out=${NETPULSE_OUT:-${NETDIAG_OUT:-}}
    mkdir -m 700 -- "$out" || exit 1
else
    mkdir -p -- "$parent" || exit 1
    out=$(mktemp -d -- "$parent/server-$(date -u +%Y%m%d-%H%M%S)-XXXXXXXX") || exit 1
fi
session=${out##*/}
case "${NETPULSE_LOG_LEVEL:-INFO}" in
    DEBUG|INFO|WARNING|ERROR|CRITICAL) ;;
    *) echo 'Invalid NETPULSE_LOG_LEVEL' >&2; exit 2;;
esac
log() {
    local levels='DEBUG INFO WARNING ERROR CRITICAL'
    local threshold=${NETPULSE_LOG_LEVEL:-INFO}
    local enabled=${levels#*"$threshold"}
    [[ $1 == "$threshold" || " $enabled " == *" $1 "* ]] || return 0
    printf '[%s] %s NetPulse/linux mode=%s session=%s %s\n' "$(date -u +%FT%TZ)" "$1" "$mode" "$session" "$2" |
        tee -a "$out/netpulse.log"
}
run() {
    local rc=0 start=$SECONDS
    log INFO "START $*"
    timeout --signal=TERM --kill-after=2 10 "$@" || rc=$?
    log INFO "END $* rc=$rc duration_seconds=$((SECONDS-start))"
}
child=
interrupted=0
stop() {
    interrupted=1
    if [[ -n $child ]]; then kill -TERM "$child" 2>/dev/null || true; fi
}
wait_for_child() {
    rc=0
    wait "$child" || rc=$?
    if ((interrupted)); then
        wait "$child" 2>/dev/null || true
        rc=143
    fi
    child=
}
trap stop TERM INT
log INFO "START output=$out"
started=$SECONDS
case "$mode" in
    snapshot)
        {
            run uname -a
            run ip -br address
            run ip -4 route show table all
            run ip -6 route show table all
            run ip rule show
            run ip -6 rule show
            run ss -lntup
            run ss -s
            run sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding net.ipv4.conf.all.rp_filter
            run cat /etc/resolv.conf
            for cmd in nft iptables-save ip6tables-save ufw firewall-cmd docker wg; do
                if command -v "$cmd" >/dev/null; then
                    case "$cmd" in
                        nft) run nft list ruleset;;
                        ufw) run ufw status verbose;;
                        firewall-cmd) run firewall-cmd --list-all-zones;;
                        docker) run docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}';;
                        wg) run wg show interfaces;;
                        *) run "$cmd";;
                    esac
                else
                    log INFO "UNAVAILABLE $cmd"
                fi
            done
        } 2>&1 | (ulimit -f 4096; exec tee "$out/server.txt") || exit 1
        ;;
    capture)
        printf '%s\n' "$client" > "$out/client-ip.txt" || exit 1
        printf '%s\n' "$ports" > "$out/ports.txt" || exit 1
        date -u +%FT%TZ > "$out/capture-start.txt" || exit 1
        (
            ulimit -f "$((max_mb * 1024))" || exit 1
            export TZ=UTC
            exec timeout --signal=INT --kill-after=5 "$seconds" tcpdump -i "$interface" -nn "${capture_args[@]}" -s "$snaplen" "host $client and (tcp or udp) and ($filter)"
        ) > "$out/$capture_name" 2> "$out/capture-stderr.txt" &
        child=$!
        wait_for_child
        date -u +%FT%TZ > "$out/capture-end.txt" || exit 1
        printf '%s\n' "$rc" > "$out/capture-exit.txt" || exit 1
        if [[ $rc != 0 && $rc != 124 ]]; then
            log ERROR "Capture incomplete rc=$rc duration_seconds=$((SECONDS-started)); check capture-stderr.txt and free space"
            exit "$rc"
        fi
        ;;
    udp-echo)
        python3 "$root/server/linux/udp_echo.py" "$@" > "$out/udp-echo.log" 2>&1 &
        child=$!
        log INFO "UDP responder starting; readiness and bind errors are in udp-echo.log"
        wait_for_child
        if ((rc)); then
            log ERROR "UDP echo stopped rc=$rc duration_seconds=$((SECONDS-started))"
            exit "$rc"
        fi
        ;;
esac
log INFO "DONE duration_seconds=$((SECONDS-started))"
