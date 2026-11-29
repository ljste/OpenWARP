param([Parameter(Mandatory)][uint32]$InterfaceIndex, [Parameter(Mandatory)][ipaddress]$IPv4, [Parameter(Mandatory)][ipaddress]$IPv6)
$ErrorActionPreference = 'Stop'
$adapter = Get-NetAdapter -InterfaceIndex $InterfaceIndex
if ($adapter.Name -ne 'OpenWARP') { throw 'The tunnel adapter changed during setup.' }
foreach ($family in 'IPv4', 'IPv6') {
    Set-NetIPInterface -InterfaceIndex $InterfaceIndex -AddressFamily $family -NlMtuBytes 1280 -InterfaceMetric 1 -DadTransmits 0 -PolicyStore ActiveStore
}
New-NetIPAddress -InterfaceIndex $InterfaceIndex -IPAddress $IPv4.IPAddressToString -PrefixLength 32 -PolicyStore ActiveStore | Out-Null
New-NetIPAddress -InterfaceIndex $InterfaceIndex -IPAddress $IPv6.IPAddressToString -PrefixLength 128 -PolicyStore ActiveStore | Out-Null
Set-DnsClientServerAddress -InterfaceIndex $InterfaceIndex -ServerAddresses @('1.1.1.1','1.0.0.1','2606:4700:4700::1111','2606:4700:4700::1001')
foreach ($prefix in '0.0.0.0/1', '128.0.0.0/1', '::/1', '8000::/1') {
    New-NetRoute -DestinationPrefix $prefix -InterfaceIndex $InterfaceIndex -RouteMetric 1 -PolicyStore ActiveStore | Out-Null
}
Clear-DnsClientCache
