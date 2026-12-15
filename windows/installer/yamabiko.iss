#ifndef MyAppVersion
  #define MyAppVersion "2.2.0"
#endif

#ifndef DistDir
  #define DistDir "..\dist\portable"
#endif

#ifndef OutputDirPath
  #define OutputDirPath "..\dist"
#endif

#ifndef OutputName
  #define OutputName "Yamabiko-Windows-v2.2.0-x64-Setup"
#endif

[Setup]
AppId={{B6E2A914-7D4C-48E1-9E23-6A0E1B9C5F42}
AppName=Yamabiko
AppVersion={#MyAppVersion}
AppPublisher=theslugger
AppPublisherURL=https://github.com/theslugger/yamabiko
DefaultDirName={autopf}\Yamabiko
DefaultGroupName=Yamabiko
AllowNoIcons=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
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

[Icons]
Name: "{group}\Yamabiko"; Filename: "{app}\Yamabiko.exe"
Name: "{group}\Uninstall Yamabiko"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Yamabiko"; Filename: "{app}\Yamabiko.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\Yamabiko.exe"; Description: "Launch Yamabiko"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{sys}\sc.exe"; Parameters: "stop YamabikoService"; Flags: runhidden; RunOnceId: "StopYamabikoSvc"
Filename: "{sys}\sc.exe"; Parameters: "delete YamabikoService"; Flags: runhidden; RunOnceId: "DeleteYamabikoSvc"
