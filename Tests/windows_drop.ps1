param([Parameter(Mandatory)][uint32]$Uplink, [Parameter(Mandatory)][ipaddress]$Dns)
$ErrorActionPreference = 'Stop'
$binary = Join-Path $env:ProgramFiles 'OpenWARP\openwarp-tunnel.exe'
$key = 'HKLM:\SOFTWARE\OpenWARP'
$sc = Join-Path $env:SystemRoot 'System32\sc.exe'
function Wait-State([string]$State) {
    $until = (Get-Date).AddSeconds(100)
    do {
        $actual = Get-ItemPropertyValue -Path $key -Name Status
        if ((Get-Service OpenWARP).Status -eq 'Running' -and $actual -eq $State) { return }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $until)
    throw "Expected $State. Last state was $actual."
}
function Request([uint32]$Code) {
    & $sc control OpenWARP $Code | Out-Null
    if ($LASTEXITCODE) { throw "Service control $Code failed ($LASTEXITCODE)." }
}
function Test-Phase([string]$Phase) {
    python "$PSScriptRoot\windows_leaks.py" $Phase --uplink $Uplink --dns $Dns.IPAddressToString
    if ($LASTEXITCODE) { throw "Leak test failed during $Phase." }
}
$service = Get-CimInstance Win32_Service -Filter "Name='OpenWARP'"
if ($service.PathName -ne ('"' + $binary + '" service') -or $service.State -ne 'Running') { throw 'Unexpected service image or state.' }
if ((Get-ItemPropertyValue $key KillSwitch) -ne 1) { throw 'Enable Kill switch before the crash test.' }
Wait-State Connected
Test-Phase connected
# Elevate only the termination of the identified LocalSystem process. SCM restarts it after 20 seconds.
$command = '$s = Get-CimInstance Win32_Service -Filter "Name=''OpenWARP''"; if ($s.ProcessId -ne ' + $service.ProcessId + ' -or $s.State -ne ''Running'') { exit 1 }; Stop-Process -Id $s.ProcessId -Force -ErrorAction Stop'
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
$process = Start-Process "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList '-NoProfile','-NonInteractive','-EncodedCommand',$encoded -Verb RunAs -WindowStyle Hidden -Wait -PassThru
if ($process.ExitCode) { throw 'Could not stop the service process.' }
try {
    if ((Get-Service OpenWARP).Status -ne 'Stopped') { throw 'Missed service crash interval.' }
    Test-Phase dropped
    if ((Get-Service OpenWARP).Status -ne 'Stopped') { throw 'Service restarted before the drop probes completed.' }
    Wait-State Connected
    Test-Phase connected
    Request 129
    Wait-State Disconnected
    Test-Phase baseline
} finally {
    if ((Get-Service OpenWARP).Status -eq 'Running') { Request 128 }
}
Wait-State Connected
Test-Phase connected
'Crash, recovery, manual release, and final connection verified.'
