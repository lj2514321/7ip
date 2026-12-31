; 7ip Windows x64 Installer (Inno Setup 6)
; Compiles directly from the assembled ..\..\dist directory.

#ifndef MyAppVersion
  #define MyAppVersion "0.1.0"
#endif

#ifndef MyOutputBaseFilename
  #define MyOutputBaseFilename "7ip-setup"
#endif

[Setup]
AppId={{B6E2A8F4-3C91-4D7E-A2B5-8F1C0D4E7A93}
AppName=7ip
AppVersion={#MyAppVersion}
AppVerName=7ip {#MyAppVersion}
AppPublisher=7ip contributors
AppPublisherURL=https://github.com/lj2514321/7ip
AppSupportURL=https://github.com/lj2514321/7ip/issues
AppUpdatesURL=https://github.com/lj2514321/7ip/releases
DefaultDirName={autopf}\7ip
DefaultGroupName=7ip
DisableProgramGroupPage=yes
AllowNoIcons=yes
LicenseFile=..\..\docs\THIRD_PARTY_NOTICES.md
SetupIconFile=..\..\assets\zipp.ico
UninstallDisplayIcon={app}\7ip-app.exe
UninstallDisplayName=7ip
OutputBaseFilename={#MyOutputBaseFilename}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ChangesAssociations=yes
CloseApplications=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"; Flags: unchecked
Name: "contextmenu"; Description: "Add classic Explorer context menu entries (Open / Smart Extract / Compress)"; GroupDescription: "Shell integration (current user, no admin required):"
Name: "fileassoc"; Description: "Register OpenWithProgids archive associations (does not hijack defaults)"; GroupDescription: "Shell integration (current user, no admin required):"

[Files]
Source: "..\..\dist\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\7ip"; Filename: "{app}\7ip-app.exe"
Name: "{autodesktop}\7ip"; Filename: "{app}\7ip-app.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\7ip-cli.exe"; Parameters: "register-menu"; StatusMsg: "Registering Explorer context menu..."; Flags: runhidden waituntilterminated; Tasks: contextmenu
Filename: "{app}\7ip-cli.exe"; Parameters: "register-assoc"; StatusMsg: "Registering file associations..."; Flags: runhidden waituntilterminated; Tasks: fileassoc
Filename: "{app}\7ip-app.exe"; Description: "Launch 7ip"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{app}\7ip-cli.exe"; Parameters: "unregister-menu"; Flags: runhidden waituntilterminated; RunOnceId: "UnregMenu"
Filename: "{app}\7ip-cli.exe"; Parameters: "unregister-assoc"; Flags: runhidden waituntilterminated; RunOnceId: "UnregAssoc"
