#!/usr/bin/env python3
"""Conservative correlation of Windows CSV with one Linux capture. No network I/O."""
import argparse,csv,datetime as dt,ipaddress,pathlib,re,collections,sys
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('client_csv',type=pathlib.Path);p.add_argument('capture_dir',type=pathlib.Path);p.add_argument('-o','--output',type=pathlib.Path,default=pathlib.Path('combined.csv'));p.add_argument('--clock-tolerance',type=float,default=2);p.add_argument('--source-ip',help='Override GeoIP only when actual server-facing source is known')
a=p.parse_args()
if not 0<=a.clock_tolerance<=60:p.error('clock tolerance must be 0..60 seconds')
def addr(s):return ipaddress.ip_address(s)
def utc(s):return dt.datetime.fromisoformat(s.replace('Z','+00:00')).astimezone(dt.timezone.utc)
def endpoint(s):
    host,port=s.rsplit('.',1);return addr(host),int(port)
cap=a.capture_dir
client=addr((cap/'client-ip.txt').read_text().strip());ports={int(x) for x in (cap/'ports.txt').read_text().strip().split(',')}
start=utc((cap/'capture-start.txt').read_text().strip());end=utc((cap/'capture-end.txt').read_text().strip());tol=dt.timedelta(seconds=a.clock_tolerance)
stderr=(cap/'capture-stderr.txt').read_text(errors='replace');dropped=re.search(r'(\d+) packets dropped by kernel',stderr);healthy=bool(dropped and int(dropped[1])==0 and 'listening on' in stderr)
packets=[]
for line in (cap/'capture.txt').read_text(errors='replace').splitlines():
    m=re.match(r'(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+)\s+.*?\bIP6?\s+(\S+) > (\S+):\s*(.*)',line)
    if not m:continue
    try:src,sp=endpoint(m[2]);dst,dp=endpoint(m[3]);stamp=utc(m[1].replace(' ','T')+'Z')
    except ValueError:continue
    f=re.search(r'Flags \[([^]]+)\]',m[4]);proto='TCP' if f else ('UDP' if re.search(r'\bUDP\b',m[4],re.I) else None)
    if proto:packets.append((stamp,src,sp,dst,dp,proto,f[1] if f else ''))
with a.client_csv.open(encoding='utf-8-sig',newline='') as f:rows=list(csv.DictReader(f))
if not rows:sys.exit('No client probes')
fields=list(rows[0])+['CaptureSource','CaptureHealth','Correlation','Inbound','Outbound','Assessment']
for r in rows:
    r.update(CaptureSource=str(client),CaptureHealth='NO_KERNEL_DROPS_REPORTED' if healthy else 'UNVERIFIED',Correlation='NOT_MATCHED',Inbound='',Outbound='',Assessment='')
    status=r['Status'];port=int(r['Port']);proto=r['Protocol'];t=utc(r['UTC']);finish=t+dt.timedelta(milliseconds=int(r['Ms']));
    if status in ('OPEN','UDP_CONFIRMED'):r['Assessment']='REACHABLE_FROM_SELECTED_SOCKET'
    elif status=='REFUSED':r['Assessment']='EXPLICIT_REFUSAL_OR_RESET; origin not established'
    elif status=='LOCAL_BIND_ERROR':r['Assessment']='LOCAL_SOCKET_SETUP_FAILED'
    elif status=='ACCESS_DENIED':r['Assessment']='ACCESS_DENIED; inspect local policy'
    elif status=='UNREACHABLE':r['Assessment']='ROUTE_OR_ICMP_UNREACHABLE'
    else:r['Assessment']='INCONCLUSIVE'
    try:source=addr(a.source_ip or r['GeoIP'])
    except ValueError:continue
    if source!=client or port not in ports or t<start or finish>end:continue
    # GeoIP may differ by destination; NAT can change ports; DNAT can change target IP.
    # Match client-facing IP and tested port, not server public IP (which may be DNATed).
    events=[x for x in packets if t-tol<=x[0]<=finish+tol and x[5]==proto]
    inc=[x for x in events if x[1]==client and x[4]==port and (proto=='UDP' or ('S' in x[6] and '.' not in x[6]))]
    out=[x for x in events if x[3]==client and x[2]==port and (proto=='UDP' or ('R' in x[6] or ('S' in x[6] and '.' in x[6])))]
    # Pair replies to observed NAT-side source port where possible.
    if inc:out=[x for x in out if x[4] in {v[2] for v in inc}]
    r['Correlation']='TIME_IP_PORT_HEURISTIC';r['Inbound']=str(len(inc));r['Outbound']=str(len(out))
    if status in ('OPEN','UDP_CONFIRMED','LOCAL_BIND_ERROR','ACCESS_DENIED'):continue
    if inc and out:
        if proto=='TCP' and any('R' in x[6] for x in out):r['Assessment']='SERVER_SIDE_RST_OBSERVED; verify listener/firewall'
        elif proto=='TCP':r['Assessment']='SERVER_SIDE_SYNACK_OBSERVED; check return path/client; correlation heuristic'
        else:r['Assessment']='SERVER_SIDE_UDP_REPLY_OBSERVED; check return path/client'
    elif inc:r['Assessment']='REQUEST_OBSERVED_NO_REPLY_IN_WINDOW; inspect server/firewall/route'
    elif out:r['Assessment']='REPLY_WITHOUT_MATCHED_REQUEST; correlation incomplete'
    elif healthy:r['Assessment']='NO_MATCHING_PACKET_OBSERVED; possible upstream/local filtering or wrong source/route'
    else:r['Assessment']='CAPTURE_UNVERIFIED; no reliable negative inference'
with a.output.open('w',encoding='utf-8-sig',newline='') as f:
    w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows(rows)
for (status,assessment),n in collections.Counter((r['Status'],r['Assessment']) for r in rows).items():print(f'{n:4} {status:20} {assessment}')
print('Report:',a.output,'\nCorrelation is heuristic; GeoIP can differ by destination, capture can contain duplicate/other traffic.')
