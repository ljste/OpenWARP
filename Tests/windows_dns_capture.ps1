#Requires -RunAsAdministrator
param([Parameter(Mandatory)][string]$InterfaceAlias, [Parameter(Mandatory)][ipaddress]$Dns)
$ErrorActionPreference = 'Stop'
$adapter = Get-NetAdapter -Name $InterfaceAlias
$key = 'HKLM:\SOFTWARE\OpenWARP'
$sc = Join-Path $env:SystemRoot 'System32\sc.exe'

function Set-Connection([bool]$Connected) {
    $code = if ($Connected) { 128 } else { 129 }
    $state = if ($Connected) { 'Connected' } else { 'Disconnected' }
    & $sc control OpenWARP $code | Out-Null
    if ($LASTEXITCODE) { throw "Could not request $state." }
    $until = (Get-Date).AddSeconds(90)
    do {
        Start-Sleep -Milliseconds 250
        if ((Get-ItemPropertyValue $key Status) -eq $state) { return }
    } while ((Get-Date) -lt $until)
    throw "Timed out waiting for $state."
}

function Measure-PhysicalDns {
    $name = 'OpenWARP-DNS-' + [guid]::NewGuid().ToString('N')
    $path = Join-Path ([IO.Path]::GetTempPath()) "$name.etl"
    $label = 'ow-' + [guid]::NewGuid().ToString('N')
    $marker = [Text.Encoding]::ASCII.GetBytes($label)
    $session = New-NetEventSession -Name $name -LocalFilePath $path -MaxFileSize 16
    try {
        Add-NetEventPacketCaptureProvider -SessionName $name -IpAddresses $Dns.IPAddressToString -IpProtocols 17 -TruncationLength 256 | Out-Null
        Add-NetEventNetworkAdapter -Name $adapter.Name -PromiscuousMode $false | Out-Null
        Start-NetEventSession -Name $name
        try {
            $udp = [Net.Sockets.UdpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
            try {
                $udp.Client.SetSocketOption([Net.Sockets.SocketOptionLevel]::IP, [Net.Sockets.SocketOptionName]31, [Net.IPAddress]::HostToNetworkOrder([int]$adapter.ifIndex))
                $bytes = [byte[]](@(0x43,0x46,1,0,0,1,0,0,0,0,0,0,$marker.Length) + $marker + @(7) + [Text.Encoding]::ASCII.GetBytes('example') + @(3) + [Text.Encoding]::ASCII.GetBytes('com') + @(0,0,1,0,1))
                $target = [Net.IPEndPoint]::new($Dns, 53)
                try { [void]$udp.Send($bytes, $bytes.Length, $target) } catch [Net.Sockets.SocketException] { }
            } finally { $udp.Dispose() }
            Resolve-DnsName "$label.example.com" -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue | Out-Null
            Start-Sleep -Seconds 1
        } finally { Stop-NetEventSession -Name $name }
        $hex = [BitConverter]::ToString($marker)
        $hits = @(Get-WinEvent -Path $path -Oldest -ErrorAction Stop | Where-Object {
            $_.ProviderName -eq 'Microsoft-Windows-NDIS-PacketCapture' -and @($_.Properties | Where-Object {
                $_.Value -is [byte[]] -and [BitConverter]::ToString($_.Value).Contains($hex)
            }).Count -gt 0
        })
        return $hits.Count
    } finally {
        Remove-NetEventSession -Name $session.Name
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path }
    }
}

if ((Get-ItemPropertyValue $key Status) -ne 'Connected') { throw 'Connect OpenWARP before starting.' }
try {
    Set-Connection $false
    $baseline = Measure-PhysicalDns
    if ($baseline -lt 1) { throw 'Capture missed the ordinary-network positive control.' }
    Set-Connection $true
    $protected = Measure-PhysicalDns
    "Physical DNS capture on $InterfaceAlias, baseline $baseline matching packets, connected $protected matching packets."
    if ($protected -ne 0) { throw 'Tagged DNS escaped over the physical adapter.' }
} finally { Set-Connection $true }
