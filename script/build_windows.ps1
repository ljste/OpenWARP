param([string]$Iscc = "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe")
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot)
$work = Join-Path (Get-Location) '.build\windows'
$stage = Join-Path $work stage
New-Item -ItemType Directory -Force $stage | Out-Null
function Get-Package([string]$Name, [string]$Uri, [string]$Hash) {
    $zip = Join-Path $work "$Name.zip"
    if (!(Test-Path $zip)) { Invoke-WebRequest -Uri $Uri -OutFile $zip -UseBasicParsing }
    if ((Get-FileHash $zip -Algorithm SHA256).Hash -ne $Hash) { throw "Checksum mismatch for $Name." }
    Expand-Archive $zip (Join-Path $work $Name) -Force
}
Get-Package wintun 'https://www.wintun.net/builds/wintun-0.14.1.zip' '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
Get-Package webview 'https://api.nuget.org/v3-flatcontainer/microsoft.web.webview2/1.0.4370.26/microsoft.web.webview2.1.0.4370.26.nupkg' '1c0dacac84b70109b3fd42f90c53a0ba942abc3a87590d7a4e0ccd86e4a06cf4'
$env:CMAKE_POLICY_VERSION_MINIMUM = '3.5'
cargo build --release --locked --manifest-path core/Cargo.toml
if ($LASTEXITCODE) { throw 'Rust build failed.' }
Copy-Item core/target/release/openwarp-tunnel.exe $stage
$runtime = Get-ChildItem (Join-Path $env:VCToolsRedistDir 'x64/Microsoft.VC*.CRT/vcruntime140.dll') -ErrorAction Stop | Select-Object -First 1
if (!$runtime) { throw 'Install the x64 C++ redistributable component of Visual Studio Build Tools.' }
Copy-Item -LiteralPath $runtime.FullName -Destination $stage
Copy-Item "$work/wintun/wintun/bin/amd64/wintun.dll" $stage
Copy-Item "$work/wintun/wintun/LICENSE.txt" "$stage/Wintun-LICENSE.txt"
Copy-Item "$work/webview/LICENSE.txt" "$stage/WebView2-LICENSE.txt"
Copy-Item "$work/webview/NOTICE.txt" "$stage/WebView2-NOTICE.txt"
Copy-Item "$work/webview/runtimes/win-x64/native/WebView2Loader.dll" $stage
$managed = "$work/webview/lib/net462"
Copy-Item "$managed/Microsoft.Web.WebView2.Core.dll","$managed/Microsoft.Web.WebView2.WinForms.dll" $stage
Copy-Item Packaging/windows/*.ps1,LICENSE $stage
$csc = "$env:SystemRoot/Microsoft.NET/Framework64/v4.0.30319/csc.exe"
& $csc /nologo /optimize+ /platform:x64 /target:winexe "/out:$stage/OpenWARP.exe" /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.ServiceProcess.dll "/r:$stage/Microsoft.Web.WebView2.Core.dll" "/r:$stage/Microsoft.Web.WebView2.WinForms.dll" Windows\Tray.cs Windows\SignIn.cs
if ($LASTEXITCODE) { throw 'Tray build failed.' }
python script/notices.py "$stage/ThirdPartyNotices.txt" x86_64-pc-windows-msvc
if ($LASTEXITCODE) { throw 'License collection failed.' }
& $Iscc Packaging/windows/OpenWARP.iss
if ($LASTEXITCODE) { throw 'Installer build failed.' }
$installer = Get-Item dist/OpenWARP-Windows-x64.exe
$hash = (Get-FileHash $installer.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
[IO.File]::WriteAllText("$($installer.FullName).sha256", "$hash  $($installer.Name)`n", [Text.Encoding]::ASCII)
