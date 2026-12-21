; Geçit Windows kurulum betiği (Inno Setup 6) — CI'da derlenir.
#ifndef AppVersion
  #define AppVersion "1.0.0"
#endif
#ifndef Arch
  #define Arch "x64"
#endif

[Setup]
AppId={{6B1E4F2C-9358-4A47-9E31-5D0C47454349}
AppName=Geçit
AppVersion={#AppVersion}
AppVerName=Geçit {#AppVersion}
AppPublisher=Geçit
DefaultDirName={autopf}\Gecit
DefaultGroupName=Geçit
DisableProgramGroupPage=yes
PrivilegesRequired=admin
#if Arch == "arm64"
ArchitecturesAllowed=arm64
ArchitecturesInstallIn64BitMode=arm64
#else
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
#endif
OutputDir=..\..\dist
OutputBaseFilename=Gecit-Setup-{#AppVersion}-{#Arch}
SetupIconFile=gecit.ico
UninstallDisplayIcon={app}\gecit.exe
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=force

[Languages]
Name: "tr"; MessagesFile: "compiler:Languages\Turkish.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
tr.DesktopIcon=Masaüstüne kısayol oluştur
en.DesktopIcon=Create a desktop shortcut
tr.Launch=Geçit'i şimdi başlat
en.Launch=Start Geçit now

[Tasks]
Name: "desktopicon"; Description: "{cm:DesktopIcon}"

[Files]
Source: "build\gecit.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "build\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "build\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Geçit"; Filename: "{app}\gecit.exe"; Parameters: "app"
Name: "{autodesktop}\Geçit"; Filename: "{app}\gecit.exe"; Parameters: "app"; Tasks: desktopicon

[Run]
Filename: "{app}\gecit.exe"; Parameters: "app"; Description: "{cm:Launch}"; Flags: nowait postinstall skipifsilent shellexec

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM gecit.exe"; Flags: runhidden; RunOnceId: "KillGecit"
