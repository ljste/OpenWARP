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
    & $helper uninstall-policy
    if ($LASTEXITCODE) { throw 'Could not release OpenWARP firewall filters.' }
    if ($service) { Invoke-ServiceControl @('delete', 'OpenWARP') }
    $key = 'HKLM:\SOFTWARE\OpenWARP'
    if (Test-Path $key) {
        foreach ($name in 'Requested','KillSwitch','AllowTailscale','Status') { Remove-ItemProperty $key -Name $name -ErrorAction SilentlyContinue }
        Remove-ItemProperty "$key/Session" -Name Requested -ErrorAction SilentlyContinue
    }
    return
}

if (!$service) {
    New-Service -Name OpenWARP -DisplayName 'OpenWARP Tunnel' -BinaryPathName ('"' + $helper + '" service') -StartupType Automatic -DependsOn BFE | Out-Null
}
Invoke-ServiceControl @('failure', 'OpenWARP', 'reset=', '86400', 'actions=', 'restart/20000/restart/20000/restart/60000')
Invoke-ServiceControl @('failureflag','OpenWARP','1')
# Local interactive sessions can query and send tray controls. Network logons cannot.
Invoke-ServiceControl @('sdset','OpenWARP','D:(D;;CR;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;CCLCSWLORCCR;;;IU)')
$key = 'HKLM:\SOFTWARE\OpenWARP'
if (!(Test-Path $key)) { New-Item $key | Out-Null }
Set-ItemProperty $key Status 'Starting service'
Start-Service OpenWARP
$until = (Get-Date).AddSeconds(20)
while ((Get-ItemPropertyValue $key Status) -eq 'Starting service' -and (Get-Date) -lt $until) {
    Start-Sleep -Milliseconds 250
}
if ((Get-Service OpenWARP).Status -ne 'Running' -or (Get-ItemPropertyValue $key Status) -match '^(Service error|Starting service)') {
    throw (Get-ItemPropertyValue $key Status)
}
