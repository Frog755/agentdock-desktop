#ifndef MyAppVersion
  #define MyAppVersion "3.0.0-alpha.6"
#endif

[Setup]
AppId={{8E9D1C7B-2C3E-4B8F-9A41-202600008322}
AppName=AgentDock
AppVersion={#MyAppVersion}
AppVerName=AgentDock {#MyAppVersion}
AppPublisher=AgentDock
AppPublisherURL=https://github.com/Frog755/agentdock-desktop
AppSupportURL=https://github.com/Frog755/agentdock-desktop/releases
DefaultDirName={autopf}\AgentDock
DefaultGroupName=AgentDock
AllowNoIcons=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
OutputDir=..\..\
OutputBaseFilename=AgentDock-Setup-x64
SetupIconFile=..\..\agentdock_desktop\assets\agentdock.ico
UninstallDisplayIcon={app}\AgentDock.exe
Compression=lzma2/normal
SolidCompression=yes
WizardStyle=modern
DisableProgramGroupPage=yes
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut (AgentDock)"; GroupDescription: "Additional icons:"; Flags: checkedonce

[Files]
Source: "..\..\dist\AgentDock\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\AgentDock"; Filename: "{app}\AgentDock.exe"; IconFilename: "{app}\AgentDock.exe"
Name: "{group}\Uninstall AgentDock"; Filename: "{uninstallexe}"
Name: "{autodesktop}\AgentDock"; Filename: "{app}\AgentDock.exe"; IconFilename: "{app}\AgentDock.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\AgentDock.exe"; Description: "Launch AgentDock now"; Flags: nowait postinstall skipifsilent
