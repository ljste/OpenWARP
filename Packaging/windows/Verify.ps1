param([uint32]$InterfaceIndex = (Get-NetAdapter -Name OpenWARP -ErrorAction Stop).ifIndex)
$ErrorActionPreference = 'Stop'
$cloudflare = @('1.1.1.1','1.0.0.1','2606:4700:4700::1111','2606:4700:4700::1001')
$servers = @(Get-DnsClientServerAddress -InterfaceIndex $InterfaceIndex | ForEach-Object ServerAddresses)
if (@(Compare-Object $cloudflare $servers).Count) { throw 'Tunnel DNS does not match the four Cloudflare resolvers.' }
foreach ($address in $cloudflare + @('8.8.8.8','2001:4860:4860::8888')) {
    $route = @(Find-NetRoute -RemoteIPAddress $address)
    if (!$route.Count -or @($route | Where-Object InterfaceIndex -ne $InterfaceIndex).Count) { throw "Route for $address bypasses OpenWARP." }
}
foreach ($ip in '1.1.1.1','[2606:4700:4700::1111]') {
    $trace = & "$env:SystemRoot\System32\curl.exe" -q --noproxy '*' --silent --show-error --fail --max-time 10 --resolve "one.one.one.one:443:$ip" 'https://one.one.one.one/cdn-cgi/trace'
    if ($LASTEXITCODE -or !($trace -match '^warp=(on|plus)$')) { throw "Cloudflare did not confirm WARP for $ip." }
    $trace | Where-Object { $_ -match '^(warp|ip)=' }
}
if (!(Resolve-DnsName -DnsOnly -NoHostsFile -Type A example.com | Where-Object IPAddress)) { throw 'Windows DNS resolution failed.' }
"Verified WARP egress on both address families and Windows DNS on interface $InterfaceIndex."
