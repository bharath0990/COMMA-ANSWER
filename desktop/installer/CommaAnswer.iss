#ifndef AppVersion
  #define AppVersion "1.8.0"
#endif

#ifndef ReleaseDir
  #define ReleaseDir "..\dist\release"
#endif

#ifndef OutputDir
  #define OutputDir "..\dist\installer"
#endif

#ifndef OutputBaseName
  #define OutputBaseName "CommaAnswerSetup-" + AppVersion
#endif

[Setup]
AppId={{8D6B4A7E-4C12-4F8B-A1E3-5E9C2D7B1A40}
AppName=Comma Answer
AppVersion={#AppVersion}
AppVerName=Comma Answer {#AppVersion}
AppPublisher=Comma Answer
AppMutex=Local\CommaAnswer.Tray
DefaultDirName={autopf}\Comma Answer
DefaultGroupName=Comma Answer
DisableProgramGroupPage=auto
PrivilegesRequired=admin
PrivilegesRequiredOverridesAllowed=commandline dialog
ArchitecturesAllowed=x86compatible or x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
AllowNoIcons=yes
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
SetupIconFile=..\src\CommaAnswer.ico
UninstallDisplayIcon={app}\CommaAnswer.exe
UninstallDisplayName=Comma Answer {#AppVersion}
OutputDir={#OutputDir}
OutputBaseFilename={#OutputBaseName}
CloseApplications=yes
RestartApplications=no
MinVersion=10.0
VersionInfoVersion={#AppVersion}.0
VersionInfoProductName=Comma Answer
VersionInfoDescription=Comma Answer Desktop Installer
#ifdef EnableSignTool
SignTool=ca_sign
SignedUninstaller=yes
#endif

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
; Ship strictly the verified Release binary only. Never include .pdb, .env, keys, or backend code.
Source: "{#ReleaseDir}\CommaAnswer.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Comma Answer"; Filename: "{app}\CommaAnswer.exe"; WorkingDir: "{app}"
Name: "{autodesktop}\Comma Answer"; Filename: "{app}\CommaAnswer.exe"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\CommaAnswer.exe"; Description: "{cm:LaunchProgram,Comma Answer}"; Flags: nowait postinstall skipifsilent unchecked

[Code]
var
  DeleteLocalConfigOnUninstall: Boolean;

function HasDotNet48OrLater(): Boolean;
var
  ReleaseVal: Cardinal;
begin
  Result := False;
  if RegQueryDWordValue(HKLM, 'SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full', 'Release', ReleaseVal) then
  begin
    Result := (ReleaseVal >= 528040);
  end;
end;

function InitializeSetup(): Boolean;
begin
  Result := HasDotNet48OrLater();
  if not Result then
  begin
    if not WizardSilent() then
    begin
      SuppressibleMsgBox(
        'Comma Answer requires Microsoft .NET Framework 4.8 or later (release 528040 or higher).' + #13#10 +
        'Please install .NET Framework 4.8 and re-run setup.',
        mbCriticalError,
        MB_OK,
        IDOK
      );
    end;
  end;
end;

function InitializeUninstall(): Boolean;
var
  LocalDataDir: string;
  Choice: Integer;
begin
  DeleteLocalConfigOnUninstall := False;
  Result := True;

  if UninstallSilent() then
  begin
    Exit;
  end;

  LocalDataDir := ExpandConstant('{localappdata}\Comma Answer');

  if MsgBox(
    'Uninstalling Comma Answer will remove the installed program files and shortcuts.' + #13#10#13#10 +
    '- User Documents are never modified or deleted.' + #13#10 +
    '- Local configuration and encrypted credentials in:' + #13#10 +
    '  ' + LocalDataDir + #13#10 +
    '  (Gemini BYOK key, device key metadata, and cached license lease) are PRESERVED by default for upgrades and reinstallation.' + #13#10#13#10 +
    'IMPORTANT LICENSING NOTICE:' + #13#10 +
    'Uninstalling Comma Answer does NOT automatically deactivate your license on the remote licensing server. ' +
    'If you are moving this license to a different computer, an administrator must reset the device binding.',
    mbInformation,
    MB_OKCANCEL
  ) <> IDOK then
  begin
    Result := False;
    Exit;
  end;

  if DirExists(LocalDataDir) then
  begin
    Choice := MsgBox(
      'Do you ALSO want to delete local configuration and encrypted credentials stored in:' + #13#10 +
      LocalDataDir + #13#10#13#10 +
      'Choose NO (recommended) to keep your local Gemini API key and license cache for reinstall or upgrade.' + #13#10 +
      'Note: Choosing YES only deletes local files on this PC; it does NOT deactivate your license on the server.',
      mbConfirmation,
      MB_YESNO or MB_DEFBUTTON2
    );
    if Choice = IDYES then
    begin
      DeleteLocalConfigOnUninstall := True;
    end;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  LocalDataDir: string;
begin
  if (CurUninstallStep = usPostUninstall) and DeleteLocalConfigOnUninstall then
  begin
    LocalDataDir := ExpandConstant('{localappdata}\Comma Answer');
    if DirExists(LocalDataDir) then
    begin
      DelTree(LocalDataDir, True, True, True);
    end;
  end;
end;
