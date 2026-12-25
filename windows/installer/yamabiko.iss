#ifndef MyAppVersion
  #define MyAppVersion "3.3.0"
#endif

#ifndef DistDir
  #define DistDir "..\dist\portable"
#endif

#ifndef OutputDirPath
  #define OutputDirPath "..\dist"
#endif

#ifndef OutputName
  #define OutputName "Yamabiko-Windows-v" + MyAppVersion + "-x64-Setup"
#endif

[Setup]
AppId={{B6E2A914-7D4C-48E1-9E23-6A0E1B9C5F42}
AppName=Yamabiko
AppVersion={#MyAppVersion}
AppPublisher=theslugger (Unofficial Native Client for tsubasa)
AppPublisherURL=https://github.com/theslugger/yamabiko-slugger
DefaultDirName={autopf}\Yamabiko
DefaultGroupName=Yamabiko
AllowNoIcons=yes
LicenseFile=..\..\LICENSE
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
OutputDir={#OutputDirPath}
OutputBaseFilename={#OutputName}
CloseApplications=yes
RestartApplications=no
UninstallDisplayIcon={app}\Yamabiko.exe

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Additional icons:"; Flags: unchecked

[Files]
Source: "{#DistDir}\Yamabiko.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#DistDir}\yamabiko-daemon.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#DistDir}\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#DistDir}\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#DistDir}\NOTICE"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#DistDir}\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#DistDir}\WINTUN-LICENSE.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Yamabiko"; Filename: "{app}\Yamabiko.exe"
Name: "{group}\Uninstall Yamabiko"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Yamabiko"; Filename: "{app}\Yamabiko.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\Yamabiko.exe"; Description: "Launch Yamabiko"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{app}\yamabiko-daemon.exe"; Parameters: "--uninstall-service"; Flags: runhidden; RunOnceId: "UninstallYamabikoSvc"

[UninstallDelete]
Type: filesandordirs; Name: "{app}\Service"
Type: filesandordirs; Name: "{commonappdata}\Yamabiko"
