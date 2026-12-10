; Inno Setup script - DOUBAJ ANTIVIRUS
; Build: iscc /DAppVersion=0.9.0 installer\doubaj_setup.iss   (after PyInstaller)
#ifndef AppVersion
  #define AppVersion "0.9.0"
#endif

[Setup]
AppId={{6B1E3A52-7C0D-4F5B-9C63-0D0BA1A9D0B7}
AppName=DOUBAJ ANTIVIRUS
AppVersion={#AppVersion}
AppPublisher=DOUBAJ AHMED
AppComments=Protection intelligente et analyse de sécurité pour Windows
DefaultDirName={autopf}\DOUBAJ Antivirus
DefaultGroupName=DOUBAJ ANTIVIRUS
UninstallDisplayIcon={app}\DOUBAJ_Antivirus.exe
UninstallDisplayName=DOUBAJ ANTIVIRUS
OutputDir=..\dist
OutputBaseFilename=DOUBAJ_Antivirus_Setup_{#AppVersion}
SetupIconFile=doubaj.ico
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
; administrator rights are needed only to write into Program Files
PrivilegesRequired=admin
LicenseFile=..\LICENSE.txt
CloseApplications=yes

[Languages]
Name: "fr"; MessagesFile: "compiler:Languages\French.isl"
Name: "ar"; MessagesFile: "compiler:Languages\Arabic.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "..\dist\DOUBAJ Antivirus\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\DOUBAJ ANTIVIRUS"; Filename: "{app}\DOUBAJ_Antivirus.exe"
Name: "{group}\Guide d'utilisation"; Filename: "{app}\_internal\documentation\GUIDE_UTILISATEUR_FR.md"
Name: "{group}\{cm:UninstallProgram,DOUBAJ ANTIVIRUS}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\DOUBAJ ANTIVIRUS"; Filename: "{app}\DOUBAJ_Antivirus.exe"; Tasks: desktopicon

[Run]
; started without admin rights (runasoriginaluser)
Filename: "{app}\DOUBAJ_Antivirus.exe"; Description: "{cm:LaunchProgram,DOUBAJ ANTIVIRUS}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
; stop only the clamd started from this installation folder (never another ClamAV install)
Filename: "powershell.exe"; Parameters: "-NoProfile -Command ""Get-Process clamd -ErrorAction SilentlyContinue | Where-Object {{ $_.Path -like '{app}\*' } | Stop-Process -Force"""; Flags: runhidden; RunOnceId: "StopClamd"

[UninstallDelete]
Type: filesandordirs; Name: "{app}"

[Code]
// Personal data (history, quarantine, settings) lives in %LOCALAPPDATA%\DOUBAJ Antivirus.
// The uninstaller asks before deleting it; quarantined files are never deleted silently.
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DataDir: String;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    DataDir := ExpandConstant('{localappdata}\DOUBAJ Antivirus');
    if DirExists(DataDir) and (not UninstallSilent) then
      if MsgBox('Supprimer aussi l''historique, les paramètres et les fichiers en quarantaine ?' + #13#10 +
         'حذف السجل والإعدادات والملفات المعزولة أيضاً؟' + #13#10#13#10 + DataDir,
         mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
        DelTree(DataDir, True, True, True);
  end;
end;
