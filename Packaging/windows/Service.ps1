param([ValidateSet('Install','Uninstall','Stop')][string]$Action)
$ErrorActionPreference = 'Stop'
$sc = Join-Path $env:SystemRoot System32\sc.exe
$helper = Join-Path $PSScriptRoot openwarp-tunnel.exe

function Invoke-ServiceControl([string[]]$Arguments) {
    & $sc @Arguments
    if ($LASTEXITCODE) { throw "Service configuration failed ($LASTEXITCODE)." }
}

$service = Get-Service OpenWARP -ErrorAction SilentlyContinue
if ($service -and $service.Status -ne 'Stopped') {
    Stop-Service OpenWARP
    $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
}
if ($Action -eq 'Stop') { return }
if ($Action -eq 'Uninstall') {
    & $helper disarm
    if ($LASTEXITCODE) { throw 'Could not release OpenWARP firewall filters.' }
    if ($service) { Invoke-ServiceControl @('delete', 'OpenWARP') }
    return
}

if (!$service) {
    New-Service -Name OpenWARP -DisplayName 'OpenWARP Tunnel' -BinaryPathName ('"' + $helper + '" service') -StartupType Automatic -DependsOn BFE | Out-Null
}
Invoke-ServiceControl @('failure', 'OpenWARP', 'reset=', '86400', 'actions=', 'restart/20000/restart/20000/restart/60000')
Invoke-ServiceControl @('failureflag','OpenWARP','1')
# Local interactive sessions can query and send the four tray controls. Network logons cannot.
Invoke-ServiceControl @('sdset','OpenWARP','D:(D;;CR;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;CCLCSWLORCCR;;;IU)')
Start-Service OpenWARP
