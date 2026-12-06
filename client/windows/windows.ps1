param(
 [string]$Target, [string]$Ports='22,443,8443',
 [ValidateRange(500,15000)][int]$TimeoutMs=2500,
 [ValidateRange(1,100)][int]$Attempts=2, [switch]$All,
 [ValidateRange(0,65535)][int]$UdpEchoPort=0, [string]$EchoToken,
 [switch]$SkipGeo, [switch]$Geo,
 [ValidateSet('DIRECT','VPN','UNSPECIFIED')][string]$Mode='UNSPECIFIED',
 [ValidateRange(0,3600)][int]$IntervalSeconds=0,
 [string]$Config, [string]$OutputDirectory,
 [ValidateSet('DEBUG','INFO','WARNING','ERROR','CRITICAL')][string]$LogLevel='INFO'
)
$ErrorActionPreference='Stop'
$root=Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$version=(Get-Content -LiteralPath (Join-Path $root 'VERSION') -Raw).Trim()
$localConfig=Join-Path $root 'config/config.json'
if($Config -or (Test-Path -LiteralPath $localConfig) -or !$Target){
 if(!$Config){$Config=$localConfig}
 $settingsJson=& python (Join-Path $root 'core/netpulse/config.py') --config $Config
 if($LASTEXITCODE -ne 0){throw 'NetPulse configuration validation failed'}
 $settings=$settingsJson | ConvertFrom-Json
 if(!$PSBoundParameters.ContainsKey('Target')){$Target=$settings.network.target}
 if(!$PSBoundParameters.ContainsKey('Ports')){$Ports=$settings.network.tcp_ports -join ','}
 if(!$PSBoundParameters.ContainsKey('TimeoutMs')){$TimeoutMs=$settings.network.timeout_ms}
 if(!$PSBoundParameters.ContainsKey('Attempts')){$Attempts=$settings.network.attempts}
 if(!$PSBoundParameters.ContainsKey('IntervalSeconds')){$IntervalSeconds=$settings.network.interval_seconds}
 if(!$PSBoundParameters.ContainsKey('OutputDirectory')){$OutputDirectory=$settings.output_directory}
}
if(!$Target -or $Target.Length -gt 253 -or [Uri]::CheckHostName($Target) -eq 'Unknown' -or
 ($Target -match '^[0-9.]+$' -and [Uri]::CheckHostName($Target) -ne 'IPv4')){
 throw 'Supply an authorized target with -Target or config/config.json'
}
if(!$OutputDirectory){$OutputDirectory=Join-Path $root 'results'}
if(!$EchoToken){$EchoToken=$env:NETPULSE_ECHO_TOKEN}
$literal=[Net.IPAddress]::None
if([Net.IPAddress]::TryParse($Target,[ref]$literal) -and $literal.ToString() -match '^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|2001:db8(?::|$))'){
 throw 'Replace the documentation address with your authorized target'
}
$portList=@($Ports.Split(',') | ForEach-Object { $n=0; if(![int]::TryParse($_.Trim(),[ref]$n) -or $n -lt 1 -or $n -gt 65535){throw "Invalid port: $_"}; $n } | Sort-Object -Unique)
if($portList.Count -gt 128){throw 'Use at most 128 distinct TCP ports'}
if($UdpEchoPort -and $EchoToken -notmatch '^[A-Za-z0-9_-]{16,64}$'){throw 'UDP echo requires a 16-64 character alphanumeric token (also _ or -)'}
$session='client-'+[DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss')+'-'+$PID
$out=Join-Path $OutputDirectory $session
[void][IO.Directory]::CreateDirectory($out)
$logPath=Join-Path $out 'client.txt'
$levels=@{DEBUG=0;INFO=1;WARNING=2;ERROR=3;CRITICAL=4}
$rows=New-Object 'System.Collections.Generic.List[object]'
$geos=New-Object 'System.Collections.Generic.List[object]'
function Say($message,$level='INFO'){
 if($levels[$level] -lt $levels[$LogLevel]){return}
 $line='[{0:o}] {1} NetPulse/windows mode={2} session={3} {4}' -f [DateTime]::UtcNow,$level,$Mode,$session,$message
 Write-Host $line
 Add-Content -LiteralPath $logPath -Value $line -Encoding UTF8
}
function Section($name,[scriptblock]$action){
 $timer=[Diagnostics.Stopwatch]::StartNew()
 Say "START $name"
 try {
  $result=& $action | Out-String -Width 240
  if($levels.INFO -ge $levels[$LogLevel]){
   Write-Host $result
   Add-Content -LiteralPath $logPath -Value $result -Encoding UTF8
  }
  Say "DONE $name duration_ms=$($timer.ElapsedMilliseconds)"
 } catch {Say "ERROR $name duration_ms=$($timer.ElapsedMilliseconds) $($_.Exception.Message)" 'ERROR'}
}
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
  $request="GET /json HTTP/1.0`r`nHost: $name`r`nUser-Agent: NetPulse/$version`r`nAccept: application/json`r`nConnection: close`r`n`r`n"
  $bytes=[Text.Encoding]::ASCII.GetBytes($request);$tls.Write($bytes,0,$bytes.Length);$tls.Flush()
  $reader=[IO.StreamReader]::new($tls,[Text.Encoding]::UTF8);$status=$reader.ReadLine(); if($status -notmatch '^HTTP/\S+ 200\b'){throw "Geo HTTP: $status"}
  while($null -ne ($line=$reader.ReadLine()) -and $line -ne ''){if($line -match '^Transfer-Encoding:\s*chunked'){throw 'Unexpected chunked HTTP/1.0 response'}}
  # HTTP/1.0 connection-close framing; limit response size.
  $buf=New-Object char[] 4096; $sb=New-Object Text.StringBuilder
  while(($n=$reader.Read($buf,0,$buf.Length)) -gt 0){[void]$sb.Append($buf,0,$n);if($sb.Length -gt 65536){throw 'Geo body too large'}}
  $j=$sb.ToString() | ConvertFrom-Json; $parsed=[Net.IPAddress]::Parse([string]$j.ip)
  if($parsed.AddressFamily -ne $family){throw 'Geo returned unexpected IP family'}
  $country=[string]$j.country
  if($country -match '^[A-Za-z]{2}$'){
   try{$country=[Globalization.RegionInfo]::new($country).EnglishName}catch{Say 'Unknown region code in GeoIP response' 'DEBUG'}
  }
  return [pscustomobject]@{PublicIP=$parsed.ToString();Country=$country;Org=$j.org;Status='OK';Peer=$s.RemoteEndPoint.ToString()}
 }catch{return [pscustomobject]@{PublicIP='';Country='';Org='';Status="ERROR: $_";Peer=''}}finally{if($reader){$reader.Dispose()};if($tls){$tls.Dispose()};if($net){$net.Dispose()};if($s){$s.Dispose()}}
}
function Probe($path,$ip,$port,$kind,$geo,$attempt){
 $s=$null;$local='';$detail='';$status='ERROR';$phase='BIND';$stamp=[DateTime]::UtcNow.ToString('o');$sw=[Diagnostics.Stopwatch]::StartNew()
 Say "TRY $kind $($path.IPAddress) -> ${ip}:$port #$attempt"
 try{
  $s=New-BoundSocket $path $kind;$local=$s.LocalEndPoint.ToString();$phase='CONNECT';Connect-Bounded $s $ip $port;$local=$s.LocalEndPoint.ToString()
  if($kind -eq 'TCP'){$status='OPEN'}else{
   $phase='UDP_ECHO';$msg='NETPULSE1:'+$EchoToken+':'+[Guid]::NewGuid().ToString('N');$bytes=[Text.Encoding]::ASCII.GetBytes($msg);[void]$s.Send($bytes);$buffer=New-Object byte[] 512;$n=$s.Receive($buffer);if([Text.Encoding]::ASCII.GetString($buffer,0,$n) -ceq $msg){$status='UDP_CONFIRMED'}else{$status='UDP_UNEXPECTED_REPLY'}
  }
 }catch{$detail=$_.Exception.Message;$status=Classify $_.Exception;if($phase -eq 'BIND'){$status='LOCAL_BIND_ERROR'}elseif($kind -eq 'UDP' -and $status -eq 'TIMEOUT'){$status='UDP_NO_REPLY'}}finally{if($s){$s.Dispose()};$sw.Stop()}
 Say "RESULT $status ($($sw.ElapsedMilliseconds) ms) $detail"
 $rows.Add([pscustomobject]@{UTC=$stamp;Interface=$path.InterfaceAlias;IfIndex=$path.InterfaceIndex;Source=$path.IPAddress;LocalEndpoint=$local;GeoIP=$geo.PublicIP;Country=$geo.Country;Target=$ip.ToString();Port=$port;Protocol=$kind;Attempt=$attempt;Status=$status;Mode=$Mode;Phase=$phase;Ms=$sw.ElapsedMilliseconds;Detail=$detail})
}
try{
 Say 'Inventory (read-only). DNS resolution and ICMP baseline use system routing.'
 Section 'Adapters' {Get-NetAdapter -IncludeHidden | Select-Object Name,InterfaceDescription,Status,ifIndex,LinkSpeed | Format-Table -AutoSize}
 Section 'IP addresses' {Get-NetIPAddress | Format-Table InterfaceAlias,InterfaceIndex,AddressFamily,IPAddress,PrefixLength,AddressState,SkipAsSource -AutoSize}
 Section 'IP interfaces' {Get-NetIPInterface | Format-Table InterfaceAlias,InterfaceIndex,AddressFamily,ConnectionState,InterfaceMetric -AutoSize}
 Section 'Route table (default compartment)' {Get-NetRoute | Sort-Object AddressFamily,InterfaceIndex,DestinationPrefix | Format-Table InterfaceIndex,DestinationPrefix,NextHop,RouteMetric,InterfaceMetric -AutoSize}
 Section 'DNS servers' {Get-DnsClientServerAddress | Format-Table InterfaceAlias,AddressFamily,ServerAddresses -AutoSize}
 Section 'DNS policy' {Get-DnsClientNrptPolicy -Effective | Format-List}
 Section 'WinHTTP proxy' {netsh winhttp show proxy}
 Section 'User proxy' {Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' | Select-Object ProxyEnable,@{Name='ProxyConfigured';Expression={[bool]$_.ProxyServer}},@{Name='PacConfigured';Expression={[bool]$_.AutoConfigURL}} | Format-List; Get-ChildItem Env: | Where-Object Name -match '^(HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY)$' | Select-Object Name}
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
 Section 'System DNS test (not interface-bound)' {if([Uri]::CheckHostName($Target) -eq 'Dns'){Resolve-DnsName -Name $Target}}
 foreach($ip in $targets){Section "System ICMP $ip" {ping.exe -n 2 -w 1000 $ip.ToString()};Section "System route $ip" {Find-NetRoute -RemoteIPAddress $ip.ToString() | Format-List}}
 foreach($p in $selected){
  Say "PATH $($p.InterfaceAlias) / $($p.IPAddress)"
  if($SkipGeo -or !$Geo){$geo=[pscustomobject]@{PublicIP='';Country='';Org='';Status='SKIPPED';Peer=''}}else{Say 'HTTPS geo lookup via interface-bound socket to ipinfo.io';$geo=Get-Geo $p}
  Say "GEO $($geo.Status) IP=$($geo.PublicIP) country=$($geo.Country) org=$($geo.Org)";$geos.Add([pscustomobject]@{Interface=$p.InterfaceAlias;IfIndex=$p.InterfaceIndex;Source=$p.IPAddress;PublicIP=$geo.PublicIP;Country=$geo.Country;Org=$geo.Org;Status=$geo.Status;Peer=$geo.Peer})
  $same=@($targets | Where-Object AddressFamily -eq ([Net.IPAddress]::Parse($p.IPAddress)).AddressFamily)
  if(!$same.Count){Say 'SKIP target: no address of matching family';continue}
  foreach($ip in $same){Section "Constrained route $ip via $($p.IPAddress)" {Find-NetRoute -RemoteIPAddress $ip.ToString() -InterfaceIndex $p.InterfaceIndex -LocalIPAddress $p.IPAddress | Format-List};foreach($port in $portList){for($a=1;$a -le $Attempts;$a++){Probe $p $ip $port TCP $geo $a;if($IntervalSeconds -and $a -lt $Attempts){Start-Sleep -Seconds $IntervalSeconds}}};if($UdpEchoPort){for($a=1;$a -le $Attempts;$a++){Probe $p $ip $UdpEchoPort UDP $geo $a}}else{Say 'UDP NOT TESTED: use dedicated echo mode; silence is not proof of filtering.'}}
 }
 Section 'Results' {$rows | Format-Table Interface,Source,Target,Port,Protocol,Attempt,Status,Ms -AutoSize}
}catch{
 Say "FAILED $($_.Exception.Message)" 'ERROR'
 throw
}finally{
 if($rows.Count){$rows | Export-Csv (Join-Path $out 'probes.csv') -NoTypeInformation -Encoding UTF8};if($geos.Count){$geos | Export-Csv (Join-Path $out 'paths.csv') -NoTypeInformation -Encoding UTF8}
 [pscustomobject]@{Target=$Target;Mode=$Mode;Session=$session;Paths=@($geos.ToArray());Probes=@($rows.ToArray())} | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $out 'client.json') -Encoding UTF8
 Say "Reports: $out"
}
