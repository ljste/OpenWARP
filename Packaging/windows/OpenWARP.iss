[Setup]
AppId={{57B142FA-0033-428C-BACF-3FA28E068823}
AppName=OpenWARP
AppVersion=0.5.0
AppPublisher=OpenWARP
AppPublisherURL=https://github.com/ljste/OpenWARP
DefaultDirName={autopf}\OpenWARP
UsePreviousAppDir=no
DisableDirPage=yes
DisableProgramGroupPage=yes
DefaultGroupName=OpenWARP
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.22000
PrivilegesRequired=admin
OutputDir=..\..\dist
OutputBaseFilename=OpenWARP-Windows-x64
Compression=lzma2
SolidCompression=yes
UninstallDisplayIcon={app}\OpenWARP.exe
CloseApplications=yes

[Files]
Source: "..\..\.build\windows\stage\*"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\.build\windows\stage\openwarp-tunnel.exe"; DestDir: "{app}"; DestName: "OpenWARP-Portal.exe"; Flags: ignoreversion

[Icons]
Name: "{group}\OpenWARP"; Filename: "{app}\OpenWARP.exe"

[Run]
Filename: "{app}\OpenWARP.exe"; Description: "Open OpenWARP in the notification area"; Flags: postinstall nowait skipifsilent runasoriginaluser

[UninstallRun]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File ""{app}\Service.ps1"" Uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "OpenWARPService"

[UninstallDelete]
Type: files; Name: "{app}\OpenWARP-Portal.exe"

[Code]
function ConfigureService(Action: String): Boolean;
var Code: Integer;
begin
  Result := Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}\Service.ps1') + '" ' + Action,
    '', SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if FileExists(ExpandConstant('{app}\Service.ps1')) then
    if not ConfigureService('Stop') then Result := 'Could not stop the installed OpenWARP service.';
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
    if not ConfigureService('Install') then RaiseException('OpenWARP service installation failed.');
end;

