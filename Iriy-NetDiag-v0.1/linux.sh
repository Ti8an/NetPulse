#!/usr/bin/env bash
set -u
umask 077
mode=${1:-snapshot}; shift || true
out="${NETDIAG_OUT:-$PWD/server-$(date -u +%Y%m%d-%H%M%S)-$$}"
mkdir -p "$out" || exit 1
log(){ printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*"; }
run(){ log "START $*"; "$@"; local rc=$?; log "END rc=$rc"; return 0; }
usage(){ echo 'linux.sh snapshot | capture CLIENT_IP SECONDS PORTS_CSV | udp-echo BIND_IP PORT CLIENT_IP TOKEN SECONDS'; }
case "$mode" in
snapshot)
 { log 'Read-only server inventory'; run uname -a; run date -u; run ip -br address; run ip -4 route show table all; run ip -6 route show table all; run ip rule show; run ip -6 rule show; run ss -lntup; run ss -s; run sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding net.ipv4.conf.all.rp_filter; run cat /etc/resolv.conf
 for cmd in nft iptables-save ip6tables-save ufw firewall-cmd docker wg; do
  if command -v "$cmd" >/dev/null; then case "$cmd" in nft) run nft list ruleset;; ufw) run ufw status verbose;; firewall-cmd) run firewall-cmd --list-all-zones;; docker) run docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}';; wg) run wg show interfaces;; *) run "$cmd";; esac; else log "NOT INSTALLED $cmd"; fi
 done
 log 'Cloud/provider firewalls are not visible here; root recommended.'; } 2>&1 | tee "$out/server.txt";;
capture)
 [[ $# == 3 ]] || { usage; exit 2; }; client=$1; seconds=$2; ports=$3
 command -v tcpdump >/dev/null && command -v python3 >/dev/null || { echo 'Install tcpdump and python3 first'; exit 2; }
 python3 -c 'import ipaddress,sys; ipaddress.ip_address(sys.argv[1])' "$client" || exit 2
 [[ $seconds =~ ^[0-9]{1,4}$ ]] && ((10#$seconds>=1 && 10#$seconds<=3600)) || exit 2
 [[ $ports =~ ^[0-9]{1,5}(,[0-9]{1,5})*$ ]] || exit 2
 IFS=, read -ra pp <<< "$ports"; filter='';for p in "${pp[@]}"; do ((10#$p>=1 && 10#$p<=65535)) || exit 2; filter+="${filter:+ or }port $((10#$p))";done
 printf '%s\n' "$client" > "$out/client-ip.txt"; printf '%s\n' "$ports" > "$out/ports.txt"
 date -u +%FT%TZ > "$out/capture-start.txt"
 log "Capture $client, $seconds seconds, ports $ports; no application payload displayed"
 TZ=UTC timeout --signal=INT "$seconds" tcpdump -i any -nn -tttt -l -s 96 "host $client and (tcp or udp) and ($filter)" > >(tee "$out/capture.txt") 2> >(tee "$out/capture-stderr.txt" >&2)
 rc=$?; wait; date -u +%FT%TZ > "$out/capture-end.txt"; log "Capture ended rc=$rc (124 normal timeout). Check dropped packets and errors in capture-stderr.txt"; [[ $rc == 0 || $rc == 124 ]] || exit "$rc";;
udp-echo)
 [[ $# == 5 ]] || { usage;exit 2; }; log 'Temporary UDP echo; no firewall changes; one allowed source IP'
 python3 - "$@" <<'PY'
import ipaddress,socket,sys,time,re,hmac
bind,port,client,token,duration=sys.argv[1:]; addr=ipaddress.ip_address(bind); peer=ipaddress.ip_address(client); port=int(port); duration=int(duration)
assert addr.version==peer.version and 1<=port<=65535 and 1<=duration<=3600 and re.fullmatch(r'[A-Za-z0-9_-]{16,64}',token), 'Invalid arguments'
with socket.socket(socket.AF_INET if addr.version==4 else socket.AF_INET6,socket.SOCK_DGRAM) as s:
    if addr.version==6:s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
    s.bind((bind,port)); s.settimeout(0.5); end=time.monotonic()+duration; prefix=('IRIYDIAG1:'+token+':').encode()
    print(f'Listening on {bind}:{port} for {client}',flush=True)
    while time.monotonic()<end:
        try: data,src=s.recvfrom(512)
        except socket.timeout: continue
        if ipaddress.ip_address(src[0])!=peer or len(data)!=len(prefix)+32 or not hmac.compare_digest(data[:len(prefix)],prefix) or not re.fullmatch(b'[0-9a-f]{32}',data[len(prefix):]): continue
        s.sendto(data,src); print(f'Confirmed datagram from {src[0]}:{src[1]}',flush=True)
PY
 rc=$?; [[ $rc == 0 ]] || exit "$rc";;
*) usage;exit 2;;
esac
log "Report directory: $out"
