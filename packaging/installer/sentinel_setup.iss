; Sentinel Security Suite — Inno Setup 6 Installer & Uninstall Wizard
; Built from Nuitka compiled distribution staged by scripts/build_nuitka.py

#ifndef MyAppName
  #define MyAppName "Sentinel Security Suite"
#endif
#ifndef MyAppShortName
  #define MyAppShortName "Sentinel"
#endif
#ifndef MyAppVersion
  #define MyAppVersion "1.3.3"
#endif
#ifndef MyAppPublisher
  #define MyAppPublisher "Sentinel Security"
#endif
#ifndef MyAppURL
  #define MyAppURL "https://github.com/zikani/simple_antivirus"
#endif
#ifndef MyAppExeName
  #define MyAppExeName "Sentinel.exe"
#endif
#ifndef MyCliExeName
  #define MyCliExeName "sentinel-cli.exe"
#endif
#ifndef MyServiceExeName
  #define MyServiceExeName "sentinel-service.exe"
#endif
#ifndef SourceDir
  #define SourceDir "..\..\dist\installer_staging"
#endif
#ifndef OutputDir
  #define OutputDir "..\..\dist\installer"
#endif
#ifndef IconFile
  #define IconFile "..\..\assets\icons\sentinel.ico"
#endif
#ifndef LicenseFile
  #define LicenseFile "EULA.txt"
#endif
#define MyAppId "{{7E4C9A1B-8D2F-4E91-9A34-2F8C1D5E6B90}"

[Setup]
AppId={#MyAppId}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\{#MyAppShortName}
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
LicenseFile={#LicenseFile}
OutputDir={#OutputDir}
OutputBaseFilename=SentinelAV-Setup-{#MyAppVersion}-x64
SetupIconFile={#IconFile}
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName} {#MyAppVersion}
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
PrivilegesRequired=admin
PrivilegesRequiredOverridesAllowed=dialog
WizardStyle=modern
WizardResizable=yes
Compression=lzma2/ultra64
SolidCompression=yes
LZMAUseSeparateProcess=yes
CloseApplications=yes
CloseApplicationsFilter=*.exe
RestartApplications=yes
ChangesEnvironment=yes
DisableProgramGroupPage=auto
Uninstallable=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Types]
Name: "full"; Description: "Full protection suite (Desktop + CLI + Local Daemon + Docs)"
Name: "compact"; Description: "Desktop protection only"
Name: "custom"; Description: "Custom installation"; Flags: iscustom

[Components]
Name: "core"; Description: "Sentinel Desktop Antivirus & Real-Time Protection"; Types: full compact custom; Flags: fixed
Name: "cli"; Description: "Sentinel Headless Scanner CLI (sentinel-cli.exe)"; Types: full custom
Name: "service"; Description: "Sentinel Local API Daemon (sentinel-service.exe)"; Types: full custom
Name: "kernel"; Description: "Windows Kernel Minifilter & Privileged SentinelService"; Types: full custom; Flags: fixed
Name: "docs"; Description: "Architecture, API & Kernel Documentation"; Types: full custom

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "startmenu"; Description: "Create Start Menu shortcuts"; GroupDescription: "{cm:AdditionalIcons}"
Name: "autostart"; Description: "Start Sentinel automatically when signing in to Windows"; GroupDescription: "Startup & Real-Time Protection:"; Flags: unchecked
Name: "addpath"; Description: "Add Sentinel CLI to PATH environment variable"; GroupDescription: "Command-Line & Shell Integration:"; Components: cli
Name: "contextmenu"; Description: "Add 'Scan with Sentinel' to Windows Explorer context menu"; GroupDescription: "Command-Line & Shell Integration:"; Components: cli
Name: "avregistration"; Description: "Register Sentinel with Windows Security Center as an antivirus product"; GroupDescription: "Protection & Security:"; Components: cli

[Files]
; Desktop executable and Nuitka standalone runtime dependencies
Source: "{#SourceDir}\*"; DestDir: "{app}"; Excludes: "{#MyCliExeName},{#MyServiceExeName},docs\*"; Components: core; Flags: ignoreversion recursesubdirs createallsubdirs
; Optional CLI & Service binaries
Source: "{#SourceDir}\{#MyCliExeName}"; DestDir: "{app}"; Components: cli; Flags: ignoreversion
Source: "{#SourceDir}\{#MyServiceExeName}"; DestDir: "{app}"; Components: service; Flags: ignoreversion
; Native Windows kernel payload (SentinelService.exe + signed minifilter package when built)
Source: "{#SourceDir}\kernel\*"; DestDir: "{app}\kernel"; Components: kernel; Flags: ignoreversion recursesubdirs createallsubdirs
; Documentation
Source: "{#SourceDir}\docs\*"; DestDir: "{app}\docs"; Components: docs; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"; Tasks: startmenu
Name: "{group}\Sentinel CLI Shell"; Filename: "{sys}\cmd.exe"; Parameters: "/K ""set PATH={app};%PATH% && ""{app}\{#MyCliExeName}"" status"""; WorkingDir: "{app}"; IconFilename: "{app}\{#MyAppExeName}"; Components: cli; Tasks: startmenu
Name: "{group}\Documentation"; Filename: "{app}\docs\INSTALLATION.md"; Components: docs; Tasks: startmenu
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"; IconFilename: "{app}\{#MyAppExeName}"; Tasks: startmenu
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
; Optional Windows sign-in launch for current user
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "Sentinel"; ValueData: """{app}\{#MyAppExeName}"""; Tasks: autostart; Flags: uninsdeletevalue

; Windows Explorer right-click 'Scan with Sentinel' for files and folders (HKLM/HKCU via HKA)
Root: HKA; Subkey: "Software\Classes\*\shell\ScanWithSentinel"; ValueType: string; ValueName: ""; ValueData: "Scan with Sentinel"; Tasks: contextmenu; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\*\shell\ScanWithSentinel"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\{#MyAppExeName}"",0"; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\*\shell\ScanWithSentinel\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyCliExeName}"" scan ""%1"""; Tasks: contextmenu

Root: HKA; Subkey: "Software\Classes\Directory\shell\ScanWithSentinel"; ValueType: string; ValueName: ""; ValueData: "Scan with Sentinel"; Tasks: contextmenu; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Directory\shell\ScanWithSentinel"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\{#MyAppExeName}"",0"; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\Directory\shell\ScanWithSentinel\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyCliExeName}"" scan ""%1"""; Tasks: contextmenu

; Windows Security Center provider registration (HKLM\...\Provider\Av|Spyware\{GUID})
; GUID matches sentinel.engine.integrations.windows_security_center.DEFAULT_PRODUCT_GUID
; Check: IsAdminInstallMode skips these cleanly in per-user installs instead of
; failing every key write with access denied.
Root: HKLM; Subkey: "Software\Microsoft\Security Center\Provider\Av\{{7E4C9A1B-8D2F-4E91-9A34-2F8C1D5E6B90}}"; ValueType: string; ValueName: "ProductName"; ValueData: "{#MyAppName}"; Flags: uninsdeletekey; Check: IsAdminInstallMode
Root: HKLM; Subkey: "Software\Microsoft\Security Center\Provider\Av\{{7E4C9A1B-8D2F-4E91-9A34-2F8C1D5E6B90}}"; ValueType: dword; ValueName: "ProductState"; ValueData: "$00061100"; Flags: uninsdeletekey; Check: IsAdminInstallMode
Root: HKLM; Subkey: "Software\Microsoft\Security Center\Provider\Av\{{7E4C9A1B-8D2F-4E91-9A34-2F8C1D5E6B90}}"; ValueType: string; ValueName: "ProductVersion"; ValueData: "{#MyAppVersion}"; Flags: uninsdeletekey; Check: IsAdminInstallMode
Root: HKLM; Subkey: "Software\Microsoft\Security Center\Provider\Av\{{7E4C9A1B-8D2F-4E91-9A34-2F8C1D5E6B90}}"; ValueType: string; ValueName: "Publisher"; ValueData: "{#MyAppPublisher}"; Flags: uninsdeletekey; Check: IsAdminInstallMode
Root: HKLM; Subkey: "Software\Microsoft\Security Center\Provider\Av\{{7E4C9A1B-8D2F-4E91-9A34-2F8C1D5E6B90}}"; ValueType: string; ValueName: "PathToSignedProductExe"; ValueData: "{app}\{#MyAppExeName}"; Flags: uninsdeletekey; Check: IsAdminInstallMode

Root: HKLM; Subkey: "Software\Microsoft\Security Center\Provider\Spyware\{{7E4C9A1B-8D2F-4E91-9A34-2F8C1D5E6B90}}"; ValueType: string; ValueName: "ProductName"; ValueData: "{#MyAppName}"; Flags: uninsdeletekey; Check: IsAdminInstallMode
Root: HKLM; Subkey: "Software\Microsoft\Security Center\Provider\Spyware\{{7E4C9A1B-8D2F-4E91-9A34-2F8C1D5E6B90}}"; ValueType: dword; ValueName: "ProductState"; ValueData: "$00061100"; Flags: uninsdeletekey; Check: IsAdminInstallMode
Root: HKLM; Subkey: "Software\Microsoft\Security Center\Provider\Spyware\{{7E4C9A1B-8D2F-4E91-9A34-2F8C1D5E6B90}}"; ValueType: string; ValueName: "ProductVersion"; ValueData: "{#MyAppVersion}"; Flags: uninsdeletekey; Check: IsAdminInstallMode
Root: HKLM; Subkey: "Software\Microsoft\Security Center\Provider\Spyware\{{7E4C9A1B-8D2F-4E91-9A34-2F8C1D5E6B90}}"; ValueType: string; ValueName: "Publisher"; ValueData: "{#MyAppPublisher}"; Flags: uninsdeletekey; Check: IsAdminInstallMode
Root: HKLM; Subkey: "Software\Microsoft\Security Center\Provider\Spyware\{{7E4C9A1B-8D2F-4E91-9A34-2F8C1D5E6B90}}"; ValueType: string; ValueName: "PathToSignedProductExe"; ValueData: "{app}\{#MyAppExeName}"; Flags: uninsdeletekey; Check: IsAdminInstallMode

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent
; Install and start the privileged native service, then install/load the minifilter.
Filename: "{sys}\sc.exe"; Parameters: "create SentinelService binPath= ""{app}\kernel\SentinelService.exe"" start= demand obj= LocalSystem"; Flags: runhidden waituntilterminated; Components: kernel; Check: KernelServiceExeExists
Filename: "{sys}\sc.exe"; Parameters: "description SentinelService ""Sentinel privileged Filter Manager and IPC host"""; Flags: runhidden waituntilterminated; Components: kernel; Check: KernelServiceExeExists
Filename: "{sys}\sc.exe"; Parameters: "start SentinelService"; Flags: runhidden waituntilterminated; Components: kernel; Check: KernelServiceExeExists
Filename: "{sys}\pnputil.exe"; Parameters: "/add-driver ""{app}\kernel\sentinel_minifilter.inf"" /install"; Flags: runhidden waituntilterminated; Components: kernel; Check: KernelDriverPackageExists
Filename: "{sys}\fltmc.exe"; Parameters: "load sentinel_minifilter"; Flags: runhidden waituntilterminated; Components: kernel; Check: KernelDriverPackageExists
; Register Sentinel with Security Center and request active AV status (Defender steps down when eligible).
Filename: "{app}\{#MyCliExeName}"; Parameters: "windows default"; Flags: runhidden waituntilterminated; Tasks: avregistration; Check: IsAdminInstallMode

[UninstallRun]
; Stop kernel components before removing program files.
Filename: "{sys}\fltmc.exe"; Parameters: "unload sentinel_minifilter"; Flags: runhidden waituntilterminated; Components: kernel; Check: KernelDriverPackageExists
Filename: "{sys}\sc.exe"; Parameters: "stop SentinelService"; Flags: runhidden waituntilterminated; Components: kernel; Check: KernelServiceExeExists
Filename: "{sys}\sc.exe"; Parameters: "delete SentinelService"; Flags: runhidden waituntilterminated; Components: kernel; Check: KernelServiceExeExists
Filename: "{sys}\sc.exe"; Parameters: "delete sentinel_minifilter"; Flags: runhidden waituntilterminated; Components: kernel; Check: KernelDriverPackageExists
Filename: "{sys}\pnputil.exe"; Parameters: "/delete-driver ""{app}\kernel\sentinel_minifilter.inf"" /uninstall /force"; Flags: runhidden waituntilterminated; Components: kernel; Check: KernelDriverPackageExists
; Remove any WMI product instances before program files are deleted.
Filename: "{app}\{#MyCliExeName}"; Parameters: "windows unregister"; Flags: runhidden waituntilterminated; Components: cli

[UninstallDelete]
Type: files; Name: "{app}\*.log"

[Code]
var
  UninstallRemoveData: Boolean;
  UninstallRemoveQuarantine: Boolean;
  UninstallCleanEnv: Boolean;

function KernelServiceExeExists(): Boolean;
begin
  Result := FileExists(ExpandConstant('{app}\kernel\SentinelService.exe'));
end;

function KernelDriverPackageExists(): Boolean;
begin
  Result := FileExists(ExpandConstant('{app}\kernel\sentinel_minifilter.inf')) and
            FileExists(ExpandConstant('{app}\kernel\sentinel_minifilter.sys'));
end;

function EnvironmentSubkey(): String;
begin
  if IsAdminInstallMode then
    Result := 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
  else
    Result := 'Environment';
end;

function EnvironmentRootKey(): Integer;
begin
  if IsAdminInstallMode then
    Result := HKEY_LOCAL_MACHINE
  else
    Result := HKEY_CURRENT_USER;
end;

procedure AddInstallDirToPath(const DirPath: String);
var
  CurrentPath: String;
  CheckNeedle: String;
  UpperPath: String;
  RootKey: Integer;
  Subkey: String;
begin
  RootKey := EnvironmentRootKey();
  Subkey := EnvironmentSubkey();
  CurrentPath := '';
  RegQueryStringValue(RootKey, Subkey, 'Path', CurrentPath);

  UpperPath := ';' + Uppercase(CurrentPath) + ';';
  CheckNeedle := ';' + Uppercase(DirPath) + ';';
  if Pos(CheckNeedle, UpperPath) > 0 then
    Exit;

  if (CurrentPath <> '') and (Copy(CurrentPath, Length(CurrentPath), 1) <> ';') then
    CurrentPath := CurrentPath + ';';
  CurrentPath := CurrentPath + DirPath;
  RegWriteExpandStringValue(RootKey, Subkey, 'Path', CurrentPath);
end;

procedure RemoveInstallDirFromPath(const DirPath: String);
var
  CurrentPath: String;
  Target: String;
  P: Integer;
  RootKey: Integer;
  Subkey: String;
begin
  RootKey := EnvironmentRootKey();
  Subkey := EnvironmentSubkey();
  if not RegQueryStringValue(RootKey, Subkey, 'Path', CurrentPath) then
    Exit;

  Target := ';' + DirPath + ';';
  CurrentPath := ';' + CurrentPath + ';';
  P := Pos(Uppercase(Target), Uppercase(CurrentPath));
  if P > 0 then
  begin
    Delete(CurrentPath, P, Length(Target) - 1);
    if (Length(CurrentPath) > 0) and (CurrentPath[1] = ';') then
      Delete(CurrentPath, 1, 1);
    if (Length(CurrentPath) > 0) and (CurrentPath[Length(CurrentPath)] = ';') then
      Delete(CurrentPath, Length(CurrentPath), 1);
    RegWriteExpandStringValue(RootKey, Subkey, 'Path', CurrentPath);
  end;
end;

procedure StopRunningSentinelProcesses();
var
  ResultCode: Integer;
begin
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM {#MyAppExeName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM {#MyServiceExeName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM {#MyCliExeName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

function ShowUninstallWizardDialog(): Boolean;
var
  Form: TSetupForm;
  HeaderLabel: TNewStaticText;
  SubLabel: TNewStaticText;
  Divider: TBevel;
  DataCheck: TNewCheckBox;
  QuarantineCheck: TNewCheckBox;
  EnvCheck: TNewCheckBox;
  WarningLabel: TNewStaticText;
  CancelBtn: TNewButton;
  NextBtn: TNewButton;
begin
  Result := True;
  UninstallRemoveData := False;
  UninstallRemoveQuarantine := False;
  UninstallCleanEnv := True;

  if UninstallSilent then
    Exit;

  Form := CreateCustomForm(490, 310, False, False);
  try
    Form.Caption := '{#MyAppName} — Uninstall Wizard';
    Form.Position := poScreenCenter;

    HeaderLabel := TNewStaticText.Create(Form);
    HeaderLabel.Parent := Form;
    HeaderLabel.Left := ScaleX(20);
    HeaderLabel.Top := ScaleY(16);
    HeaderLabel.Width := Form.ClientWidth - ScaleX(40);
    HeaderLabel.Font.Style := [fsBold];
    HeaderLabel.Font.Size := 11;
    HeaderLabel.Caption := 'Uninstall {#MyAppName} ({#MyAppVersion})';

    SubLabel := TNewStaticText.Create(Form);
    SubLabel.Parent := Form;
    SubLabel.Left := ScaleX(20);
    SubLabel.Top := ScaleY(44);
    SubLabel.Width := Form.ClientWidth - ScaleX(40);
    SubLabel.WordWrap := True;
    SubLabel.Caption :=
      'Choose how application settings, scan logs, and your encrypted Quarantine Vault should be handled after removing program files:';

    Divider := TBevel.Create(Form);
    Divider.Parent := Form;
    Divider.Left := ScaleX(20);
    Divider.Top := ScaleY(82);
    Divider.Width := Form.ClientWidth - ScaleX(40);
    Divider.Height := ScaleY(2);
    Divider.Shape := bsTopLine;

    EnvCheck := TNewCheckBox.Create(Form);
    EnvCheck.Parent := Form;
    EnvCheck.Left := ScaleX(24);
    EnvCheck.Top := ScaleY(96);
    EnvCheck.Width := Form.ClientWidth - ScaleX(48);
    EnvCheck.Caption := 'Remove Sentinel CLI from PATH and clean shell integrations';
    EnvCheck.Checked := True;

    DataCheck := TNewCheckBox.Create(Form);
    DataCheck.Parent := Form;
    DataCheck.Left := ScaleX(24);
    DataCheck.Top := ScaleY(126);
    DataCheck.Width := Form.ClientWidth - ScaleX(48);
    DataCheck.Caption := 'Delete configuration, scan database, and logs (%APPDATA%\Sentinel)';
    DataCheck.Checked := False;

    QuarantineCheck := TNewCheckBox.Create(Form);
    QuarantineCheck.Parent := Form;
    QuarantineCheck.Left := ScaleX(24);
    QuarantineCheck.Top := ScaleY(156);
    QuarantineCheck.Width := Form.ClientWidth - ScaleX(48);
    QuarantineCheck.Caption := 'Permanently delete encrypted Quarantine Vault (cannot be undone)';
    QuarantineCheck.Checked := False;

    WarningLabel := TNewStaticText.Create(Form);
    WarningLabel.Parent := Form;
    WarningLabel.Left := ScaleX(24);
    WarningLabel.Top := ScaleY(192);
    WarningLabel.Width := Form.ClientWidth - ScaleX(48);
    WarningLabel.WordWrap := True;
    WarningLabel.Caption :=
      'Safety Note: Your Quarantine Vault is preserved by default so isolated files remain recoverable if needed.';

    CancelBtn := TNewButton.Create(Form);
    CancelBtn.Parent := Form;
    CancelBtn.Width := ScaleX(92);
    CancelBtn.Height := ScaleY(28);
    CancelBtn.Left := Form.ClientWidth - ScaleX(212);
    CancelBtn.Top := Form.ClientHeight - ScaleY(44);
    CancelBtn.Caption := 'Cancel';
    CancelBtn.Cancel := True;
    CancelBtn.ModalResult := mrCancel;

    NextBtn := TNewButton.Create(Form);
    NextBtn.Parent := Form;
    NextBtn.Width := ScaleX(96);
    NextBtn.Height := ScaleY(28);
    NextBtn.Left := Form.ClientWidth - ScaleX(112);
    NextBtn.Top := Form.ClientHeight - ScaleY(44);
    NextBtn.Caption := 'Uninstall';
    NextBtn.Default := True;
    NextBtn.ModalResult := mrOk;

    if Form.ShowModal() <> mrOk then
    begin
      Result := False;
      Exit;
    end;

    UninstallCleanEnv := EnvCheck.Checked;
    UninstallRemoveData := DataCheck.Checked;
    UninstallRemoveQuarantine := QuarantineCheck.Checked;

    if UninstallRemoveQuarantine then
    begin
      if MsgBox(
        'You selected permanent deletion of the Quarantine Vault (%APPDATA%\Sentinel\quarantine).' + #13#10#13#10 +
        'Any quarantined items will be permanently erased and cannot be restored. Continue?',
        mbConfirmation, MB_YESNO or MB_DEFBUTTON2) <> IDYES then
      begin
        Result := False;
        Exit;
      end;
    end;
  finally
    Form.Free();
  end;
end;

procedure CleanupUserAppData();
var
  DataRoot: String;
  QuarantinePath: String;
begin
  DataRoot := ExpandConstant('{userappdata}\{#MyAppShortName}');
  QuarantinePath := DataRoot + '\quarantine';

  if UninstallRemoveQuarantine and DirExists(QuarantinePath) then
    DelTree(QuarantinePath, True, True, True);

  if UninstallRemoveData and DirExists(DataRoot) then
  begin
    DeleteFile(DataRoot + '\config.json');
    DeleteFile(DataRoot + '\sentinel.db');
    DeleteFile(DataRoot + '\sentinel.db-journal');
    DeleteFile(DataRoot + '\sentinel.db-wal');
    DeleteFile(DataRoot + '\sentinel.db-shm');
    DeleteFile(DataRoot + '\signatures.db');
    DeleteFile(DataRoot + '\signatures.db-journal');
    DeleteFile(DataRoot + '\signatures.db-wal');
    DeleteFile(DataRoot + '\signatures.db-shm');
    DeleteFile(DataRoot + '\core_definitions.db');
    DeleteFile(DataRoot + '\core_definitions.db-journal');
    DeleteFile(DataRoot + '\core_definitions.db-wal');
    DeleteFile(DataRoot + '\core_definitions.db-shm');
    DeleteFile(DataRoot + '\scan_cache.db');
    DeleteFile(DataRoot + '\scan_cache.db-journal');
    DeleteFile(DataRoot + '\scan_cache.db-wal');
    DeleteFile(DataRoot + '\scan_cache.db-shm');
    DeleteFile(DataRoot + '\realtime_recovery.db');
    DeleteFile(DataRoot + '\realtime_recovery.db-journal');
    DeleteFile(DataRoot + '\realtime_recovery.db-wal');
    DeleteFile(DataRoot + '\realtime_recovery.db-shm');
    DelTree(DataRoot + '\definitions_lkg', True, True, True);
    DelTree(DataRoot + '\logs', True, True, True);
    DelTree(DataRoot + '\cache', True, True, True);
    RemoveDir(DataRoot);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssInstall then
    StopRunningSentinelProcesses();

  if CurStep = ssPostInstall then
  begin
    if WizardIsTaskSelected('addpath') then
      AddInstallDirToPath(ExpandConstant('{app}'));
  end;
end;

function InitializeUninstall(): Boolean;
begin
  Result := ShowUninstallWizardDialog();
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    StopRunningSentinelProcesses();
  end
  else if CurUninstallStep = usPostUninstall then
  begin
    if UninstallCleanEnv then
      RemoveInstallDirFromPath(ExpandConstant('{app}'));
    CleanupUserAppData();
    RemoveDir(ExpandConstant('{app}'));
  end;
end;
