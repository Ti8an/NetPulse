param(
 [string]$Target, [string]$Ports='22,80,232,443,2053,8443,51821',
 [ValidateRange(500,15000)][int]$TimeoutMs=2500,
 [ValidateRange(1,5)][int]$Attempts=2, [switch]$All,
 [ValidateRange(0,65535)][int]$UdpEchoPort=0, [string]$EchoToken,
 [switch]$SkipGeo
)
$ErrorActionPreference='Stop'
if (!$Target) {$Target=Read-Host 'Your Linux server IP or hostname'}
if (!$Target.Trim()) {throw 'Target is required'}
$portList=@($Ports.Split(',') | ForEach-Object { $n=0; if(![int]::TryParse($_.Trim(),[ref]$n) -or $n -lt 1 -or $n -gt 65535){throw "Invalid port: $_"}; $n } | Sort-Object -Unique)
if($UdpEchoPort -and $EchoToken -notmatch '^[A-Za-z0-9_-]{16,64}$'){throw 'UDP echo requires a 16-64 character alphanumeric token (also _ or -)'}
$out=Join-Path $PSScriptRoot ('client-'+[DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss')+'-'+$PID)
New-Item -ItemType Directory -Path $out | Out-Null
$rows=New-Object 'System.Collections.Generic.List[object]'
$geos=New-Object 'System.Collections.Generic.List[object]'
function Say($s){Write-Host ('[{0}] {1}' -f [DateTime]::UtcNow.ToString('HH:mm:ss.fffZ'),$s)}
function Section($name,[scriptblock]$action){Say "START $name"; try { & $action | Out-String -Width 240 | Write-Host; Say "DONE $name" } catch {Say "ERROR $name : $_"}}
function New-BoundSocket($path,$kind){
 $addr=[Net.IPAddress]::Parse($path.IPAddress)
 if($kind -eq 'TCP'){$s=[Net.Sockets.Socket]::new($addr.AddressFamily,[Net.Sockets.SocketType]::Stream,[Net.Sockets.ProtocolType]::Tcp)}
 else {$s=[Net.Sockets.Socket]::new($addr.AddressFamily,[Net.Sockets.SocketType]::Dgram,[Net.Sockets.ProtocolType]::Udp)}
 try {
  $idx=[int]$path.InterfaceIndex
  if($addr.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork){$level=[Net.Sockets.SocketOptionLevel]::IP; $idx=[Net.IPAddress]::HostToNetworkOrder($idx)}else{$level=[Net.Sockets.SocketOptionLevel]::IPv6}
  # Winsock IP_UNICAST_IF / IPV6_UNICAST_IF = 31. No silent fallback.
  $s.SetSocketOption($level,[Net.Sockets.SocketOptionName]31,[int]$idx)
  $s.Bind([Net.IPEndPoint]::new($addr,0)); $s.ReceiveTimeout=$TimeoutMs; $s.SendTimeout=$TimeoutMs
  return $s
 }catch{$s.Dispose();throw}
}
function Connect-Bounded($s,$ip,$port){
 $ar=$s.BeginConnect([Net.IPEndPoint]::new($ip,$port),$null,$null)
 try {if(!$ar.AsyncWaitHandle.WaitOne($TimeoutMs)){throw [TimeoutException]::new('Connect deadline')}; $s.EndConnect($ar)} finally {$ar.AsyncWaitHandle.Close()}
}
function Classify($e){
 $x=$e; while($x){if($x -is [TimeoutException]){return 'TIMEOUT'}; if($x -is [Net.Sockets.SocketException]){switch($x.SocketErrorCode.ToString()){'ConnectionRefused'{return 'REFUSED'} 'ConnectionReset'{return 'RESET'} 'TimedOut'{return 'TIMEOUT'} 'WouldBlock'{return 'TIMEOUT'} 'AccessDenied'{return 'ACCESS_DENIED'} 'NetworkUnreachable'{return 'UNREACHABLE'} 'HostUnreachable'{return 'UNREACHABLE'} 'AddressNotAvailable'{return 'LOCAL_ADDRESS_ERROR'} default{return ('SOCKET_'+$x.SocketErrorCode)}}}; $x=$x.InnerException}; return 'ERROR'
}
function Get-Geo($path){
 $name='ipinfo.io'; $family=([Net.IPAddress]::Parse($path.IPAddress)).AddressFamily
 $s=$null;$net=$null;$tls=$null;$reader=$null
 try {
  $ips=@([Net.Dns]::GetHostAddresses($name) | Where-Object AddressFamily -eq $family)
  if(!$ips.Count){throw 'No DNS address for this family'}
  $last=''; foreach($ip in $ips){
   try{$s=New-BoundSocket $path TCP; Connect-Bounded $s $ip 443; break}catch{$last="$_";if($s){$s.Dispose()};$s=$null}
  }
  if(!$s){throw "Geo connect failed: $last"}
  $net=[Net.Sockets.NetworkStream]::new($s,$false);$net.ReadTimeout=8000;$net.WriteTimeout=8000
  $tls=[Net.Security.SslStream]::new($net,$false);$tls.AuthenticateAsClient($name)
  $request="GET /json HTTP/1.0`r`nHost: $name`r`nUser-Agent: Iriy-NetDiag/0.1`r`nAccept: application/json`r`nConnection: close`r`n`r`n"
  $bytes=[Text.Encoding]::ASCII.GetBytes($request);$tls.Write($bytes,0,$bytes.Length);$tls.Flush()
  $reader=[IO.StreamReader]::new($tls,[Text.Encoding]::UTF8);$status=$reader.ReadLine(); if($status -notmatch '^HTTP/\S+ 200\b'){throw "Geo HTTP: $status"}
  $length=-1;while($null -ne ($line=$reader.ReadLine()) -and $line -ne ''){if($line -match '^Transfer-Encoding:\s*chunked'){throw 'Unexpected chunked HTTP/1.0 response'};if($line -match '^Content-Length:\s*(\d+)'){$length=[int]$Matches[1]}}
  # HTTP/1.0 connection-close framing; limit response size.
  $buf=New-Object char[] 4096; $sb=New-Object Text.StringBuilder
  while(($n=$reader.Read($buf,0,$buf.Length)) -gt 0){[void]$sb.Append($buf,0,$n);if($sb.Length -gt 65536){throw 'Geo body too large'}}
  $j=$sb.ToString() | ConvertFrom-Json; $parsed=[Net.IPAddress]::Parse([string]$j.ip)
  if($parsed.AddressFamily -ne $family){throw 'Geo returned unexpected IP family'}
  $country=[string]$j.country; try{$country=[Globalization.RegionInfo]::new($country).EnglishName}catch{}
  return [pscustomobject]@{PublicIP=$parsed.ToString();Country=$country;Org=$j.org;Status='OK';Peer=$s.RemoteEndPoint.ToString()}
 }catch{return [pscustomobject]@{PublicIP='';Country='';Org='';Status="ERROR: $_";Peer=''}}finally{if($reader){$reader.Dispose()};if($tls){$tls.Dispose()};if($net){$net.Dispose()};if($s){$s.Dispose()}}
}
function Probe($path,$ip,$port,$kind,$geo,$attempt){
 $s=$null;$local='';$detail='';$status='ERROR';$phase='BIND';$stamp=[DateTime]::UtcNow.ToString('o');$sw=[Diagnostics.Stopwatch]::StartNew()
 Say "TRY $kind $($path.IPAddress) -> ${ip}:$port #$attempt"
 try{
  $s=New-BoundSocket $path $kind;$local=$s.LocalEndPoint.ToString();$phase='CONNECT';Connect-Bounded $s $ip $port;$local=$s.LocalEndPoint.ToString()
  if($kind -eq 'TCP'){$status='OPEN'}else{
   $phase='UDP_ECHO';$msg='IRIYDIAG1:'+$EchoToken+':'+[Guid]::NewGuid().ToString('N');$bytes=[Text.Encoding]::ASCII.GetBytes($msg);[void]$s.Send($bytes);$buffer=New-Object byte[] 512;$n=$s.Receive($buffer);if([Text.Encoding]::ASCII.GetString($buffer,0,$n) -ceq $msg){$status='UDP_CONFIRMED'}else{$status='UDP_UNEXPECTED_REPLY'}
  }
 }catch{$detail=$_.Exception.Message;$status=Classify $_.Exception;if($phase -eq 'BIND'){$status='LOCAL_BIND_ERROR'}elseif($kind -eq 'UDP' -and $status -eq 'TIMEOUT'){$status='UDP_NO_REPLY'}}finally{if($s){$s.Dispose()};$sw.Stop()}
 Say "RESULT $status ($($sw.ElapsedMilliseconds) ms) $detail"
 $rows.Add([pscustomobject]@{UTC=$stamp;Interface=$path.InterfaceAlias;IfIndex=$path.InterfaceIndex;Source=$path.IPAddress;LocalEndpoint=$local;GeoIP=$geo.PublicIP;Country=$geo.Country;Target=$ip.ToString();Port=$port;Protocol=$kind;Attempt=$attempt;Status=$status;Phase=$phase;Ms=$sw.ElapsedMilliseconds;Detail=$detail})
}
Start-Transcript -Path (Join-Path $out 'client.txt') | Out-Null
try{
 Say 'Inventory (read-only). DNS resolution and ICMP baseline use system routing.'
 Section 'Adapters' {Get-NetAdapter -IncludeHidden | Select-Object Name,InterfaceDescription,Status,ifIndex,LinkSpeed | Format-Table -AutoSize}
 Section 'IP addresses' {Get-NetIPAddress | Format-Table InterfaceAlias,InterfaceIndex,AddressFamily,IPAddress,PrefixLength,AddressState,SkipAsSource -AutoSize}
 Section 'IP interfaces' {Get-NetIPInterface | Format-Table InterfaceAlias,InterfaceIndex,AddressFamily,ConnectionState,InterfaceMetric -AutoSize}
 Section 'Route table (default compartment)' {Get-NetRoute | Sort-Object AddressFamily,InterfaceIndex,DestinationPrefix | Format-Table InterfaceIndex,DestinationPrefix,NextHop,RouteMetric,InterfaceMetric -AutoSize}
 Section 'DNS servers' {Get-DnsClientServerAddress | Format-Table InterfaceAlias,AddressFamily,ServerAddresses -AutoSize}
 Section 'DNS policy' {Get-DnsClientNrptPolicy -Effective | Format-List}
 Section 'WinHTTP proxy' {netsh winhttp show proxy}
 Section 'User proxy' {Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' | Select-Object ProxyEnable,ProxyServer,AutoConfigURL | Format-List; Get-ChildItem Env: | Where-Object Name -match '^(HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY)$' | Select-Object Name}
 Section 'Windows Firewall profiles' {Get-NetFirewallProfile | Format-Table Name,Enabled,DefaultInboundAction,DefaultOutboundAction -AutoSize}
 Section 'Enabled outbound block rules' {Get-NetFirewallRule -PolicyStore ActiveStore -Enabled True -Direction Outbound -Action Block | Select-Object DisplayName,Profile,PolicyStoreSource | Format-Table -AutoSize}
 Section 'VPN connections (Windows built-in)' {Get-VpnConnection | Select-Object Name,ConnectionStatus,SplitTunneling,TunnelType | Format-Table;Get-VpnConnection -AllUserConnection | Select-Object Name,ConnectionStatus,SplitTunneling,TunnelType | Format-Table}
 Section 'ICS service' {Get-Service SharedAccess | Format-Table Name,Status,StartType}
 $ifs=@(Get-NetIPInterface | Where-Object ConnectionState -eq 'Connected');$routes=@(Get-NetRoute)
 $paths=@(Get-NetIPAddress | Where-Object { $a=$_; $connected=@($ifs | Where-Object {$_.InterfaceIndex -eq $a.InterfaceIndex -and $_.AddressFamily -eq $a.AddressFamily}); $a.AddressState -eq 'Preferred' -and $connected.Count -gt 0 -and $a.IPAddress -notmatch '^(127\.|169\.254\.|::1$|fe[89ab][0-9a-f]:|0\.0\.0\.0$|::$)' } | Sort-Object InterfaceIndex,AddressFamily,IPAddress)
 if(!$paths.Count){throw 'No connected usable source addresses found'}
 Say 'Candidate paths (not proof of Internet access):'
 for($i=0;$i -lt $paths.Count;$i++){ $p=$paths[$i];$r=@($routes | Where-Object {$_.InterfaceIndex -eq $p.InterfaceIndex -and $_.AddressFamily -eq $p.AddressFamily -and $_.DestinationPrefix -in @('0.0.0.0/0','0.0.0.0/1','128.0.0.0/1','::/0','::/1','8000::/1')});$hint=($r | ForEach-Object {"$($_.DestinationPrefix) via $($_.NextHop)"}) -join '; ';Write-Host ('{0}: {1} if={2} {3} [{4}]' -f ($i+1),$p.InterfaceAlias,$p.InterfaceIndex,$p.IPAddress,$hint) }
 if($All){$selected=$paths}else{ $choice=Read-Host 'Select number or A for all'; if($choice -eq 'A'){$selected=$paths}else{$k=0;if(![int]::TryParse($choice,[ref]$k) -or $k -lt 1 -or $k -gt $paths.Count){throw 'Invalid choice'};$selected=@($paths[$k-1])}}
 Say "Resolve target $Target";$targets=@([Net.Dns]::GetHostAddresses($Target) | Select-Object -Unique);if(!$targets.Count){throw 'No target addresses'};Say ($targets -join ', ')
 Section 'System DNS test (not interface-bound)' {Resolve-DnsName ipinfo.io -Type A;Resolve-DnsName ipinfo.io -Type AAAA}
 foreach($ip in $targets){Section "System ICMP $ip" {ping.exe -n 2 -w 1000 $ip.ToString()};Section "System route $ip" {Find-NetRoute -RemoteIPAddress $ip.ToString() | Format-List}}
 foreach($p in $selected){
  Say "PATH $($p.InterfaceAlias) / $($p.IPAddress)"
  if($SkipGeo){$geo=[pscustomobject]@{PublicIP='';Country='';Org='';Status='SKIPPED';Peer=''}}else{Say 'HTTPS geo lookup via interface-bound socket to ipinfo.io';$geo=Get-Geo $p}
  Say "GEO $($geo.Status) IP=$($geo.PublicIP) country=$($geo.Country) org=$($geo.Org)";$geos.Add([pscustomobject]@{Interface=$p.InterfaceAlias;IfIndex=$p.InterfaceIndex;Source=$p.IPAddress;PublicIP=$geo.PublicIP;Country=$geo.Country;Org=$geo.Org;Status=$geo.Status;Peer=$geo.Peer})
  $same=@($targets | Where-Object AddressFamily -eq ([Net.IPAddress]::Parse($p.IPAddress)).AddressFamily)
  if(!$same.Count){Say 'SKIP target: no address of matching family';continue}
  foreach($ip in $same){Section "Constrained route $ip via $($p.IPAddress)" {Find-NetRoute -RemoteIPAddress $ip.ToString() -InterfaceIndex $p.InterfaceIndex -LocalIPAddress $p.IPAddress | Format-List};foreach($port in $portList){for($a=1;$a -le $Attempts;$a++){Probe $p $ip $port TCP $geo $a}};if($UdpEchoPort){for($a=1;$a -le $Attempts;$a++){Probe $p $ip $UdpEchoPort UDP $geo $a}}else{Say 'UDP NOT TESTED: use dedicated echo mode; silence is not proof of filtering.'}}
 }
 Section 'Results' {$rows | Format-Table Interface,Source,Target,Port,Protocol,Attempt,Status,Ms -AutoSize}
}finally{
 if($rows.Count){$rows | Export-Csv (Join-Path $out 'probes.csv') -NoTypeInformation -Encoding UTF8};if($geos.Count){$geos | Export-Csv (Join-Path $out 'paths.csv') -NoTypeInformation -Encoding UTF8}
 [pscustomobject]@{Target=$Target;Paths=@($geos.ToArray());Probes=@($rows.ToArray())} | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $out 'client.json') -Encoding UTF8
 Say "Reports: $out";Stop-Transcript | Out-Null
}
