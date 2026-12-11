; Per-user installer. AppId stays fixed so upgrades replace the same install.
#ifndef AppVersion
  #error Pass /DAppVersion=x.y.z
#endif
#ifndef Payload
  #error Pass /DPayload=path\to\payload
#endif

[Setup]
AppId={{8F3C2A91-6B14-4E7D-A5C0-1D9E4B7F2A63}
AppName=VaultBuddy
AppVersion={#AppVersion}
AppVerName=VaultBuddy {#AppVersion}
AppPublisher=VaultBuddy
AppPublisherURL=https://github.com/JaredScar/vaultbuddy
AppSupportURL=https://github.com/JaredScar/vaultbuddy
AppUpdatesURL=https://github.com/JaredScar/vaultbuddy/releases
VersionInfoVersion={#AppVersion}.0
VersionInfoProductName=VaultBuddy
VersionInfoDescription=Encrypted buddy backups for Bitwarden and Vaultwarden
DefaultDirName={localappdata}\Programs\VaultBuddy
DefaultGroupName=VaultBuddy
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\..\build
OutputBaseFilename=VaultBuddy-Setup-{#AppVersion}-win-x64
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
LicenseFile=..\..\LICENSE
InfoAfterFile=after.txt
ChangesEnvironment=yes
CloseApplications=no
UninstallDisplayIcon={app}\node.exe
MinVersion=10.0

[Files]
Source: "{#Payload}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Registry]
; Append this install to the user PATH. uninsneveruninstall avoids restoring a stale PATH snapshot.
Root: HKCU; Subkey: "Environment"; ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}"; Check: NeedsAddPath('{app}'); Flags: preservestringtype uninsneveruninstall

[Code]
function NeedsAddPath(Param: string): Boolean;
var
  OrigPath: string;
begin
  if not RegQueryStringValue(HKCU, 'Environment', 'Path', OrigPath) then
  begin
    Result := True;
    exit;
  end;
  Result := Pos(';' + Uppercase(Param) + ';', ';' + Uppercase(OrigPath) + ';') = 0;
end;

function RemoveDirFromPath(const Path, Dir: string): string;
var
  Work, Piece: string;
  P: Integer;
begin
  Work := Path;
  Result := '';
  while Work <> '' do
  begin
    P := Pos(';', Work);
    if P = 0 then
    begin
      Piece := Work;
      Work := '';
    end
    else
    begin
      Piece := Copy(Work, 1, P - 1);
      Work := Copy(Work, P + 1, MaxInt);
    end;
    if (Piece <> '') and (CompareText(Piece, Dir) <> 0) then
    begin
      if Result <> '' then Result := Result + ';';
      Result := Result + Piece;
    end;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Path, Updated: string;
  Dir: string;
begin
  if CurUninstallStep <> usPostUninstall then exit;
  Dir := ExpandConstant('{app}');
  if not RegQueryStringValue(HKCU, 'Environment', 'Path', Path) then exit;
  Updated := RemoveDirFromPath(Path, Dir);
  if Updated <> Path then
  begin
    RegWriteExpandStringValue(HKCU, 'Environment', 'Path', Updated);
  end;
end;
