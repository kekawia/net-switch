#ifndef AppVersion
  #error Pass /DAppVersion via scripts/build-windows-installer.ps1
#endif
#ifndef StageDir
  #error Pass /DStageDir with the allowlisted staging directory
#endif
#ifndef OutputDir
  #error Pass /DOutputDir with the installer output directory
#endif
#ifndef AppArch
  #error Pass /DAppArch (x64 or arm64) via scripts/build-windows-installer.ps1
#endif
#if AppArch == "arm64"
  #define AllowedArch "arm64"
#elif AppArch == "x64"
  #define AllowedArch "x64compatible"
#else
  #error AppArch must be x64 or arm64
#endif

[Setup]
AppId={{3ECce0AD-AE44-4768-8219-2C15C098976C}
AppName=Net Switch
AppVersion={#AppVersion}
; The file version Explorer shows, and SignPath checks, on the installer.
VersionInfoVersion={#AppVersion}
AppPublisher=Net Switch
DefaultDirName={autopf}\Net Switch
DefaultGroupName=Net Switch
DisableProgramGroupPage=yes
UsePreviousAppDir=yes
; The services start before anybody signs in and connects a network drive.
AllowNetworkDrive=no
AllowUNCPath=no
WizardStyle=modern
PrivilegesRequired=admin
ArchitecturesAllowed={#AllowedArch}
ArchitecturesInstallIn64BitMode={#AllowedArch}
#if AppArch == "arm64"
MinVersion=10.0.22000
#else
MinVersion=10.0.19045
#endif
SetupIconFile={#StageDir}\assets\net-switch.ico
UninstallDisplayIcon={app}\assets\net-switch.ico
OutputDir={#OutputDir}
OutputBaseFilename=NetSwitch-Setup-{#AppVersion}-{#AppArch}
Compression=lzma2
SolidCompression=yes
CloseApplications=no
RestartApplications=no
UninstallLogging=yes
#ifdef SignedUninstallerDir
; Signed releases only (scripts/build-windows-installer.ps1 -ForSigning and
; -SignedFrom): the uninstaller, which is also Setup's temporary copy of
; itself, carries the signature SignPath put on the file in this folder.
SignedUninstaller=yes
SignedUninstallerDir={#SignedUninstallerDir}
#endif

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Shortcuts:"; Flags: unchecked

[Files]
; StageDir is extracted into {tmp}\stage during PrepareToInstall so netswitchctl
; validates hashes, stages {app}\app-{#AppVersion}, and commits or rolls back
; atomically before Inno Setup modifies [Files], shortcuts, or Uninstall entries.
Source: "{#StageDir}\*"; DestDir: "{tmp}\stage"; Flags: dontcopy noencryption recursesubdirs createallsubdirs
Source: "{#StageDir}\assets\net-switch.ico"; DestDir: "{app}\assets"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Net Switch"; Filename: "{app}\netswitch-desktop.exe"; WorkingDir: "{app}"; IconFilename: "{app}\assets\net-switch.ico"
Name: "{autodesktop}\Net Switch"; Filename: "{app}\netswitch-desktop.exe"; WorkingDir: "{app}"; IconFilename: "{app}\assets\net-switch.ico"; Tasks: desktopicon

[UninstallDelete]
; netswitchctl install creates {app} and {app}\assets (publishRootDesktopFiles)
; before [Files] copies the icon in, so Inno never records either folder and
; would leave both behind, empty, when a fresh install is uninstalled (installs
; that began as 0.3.x had them recorded by that version's Inno). Entries run in
; reverse after everything else, and a folder still holding unins000.* is
; retried once Inno deletes those (Setup.UninstallLog.pas, DirsNotRemoved).
Type: dirifempty; Name: "{app}"
Type: dirifempty; Name: "{app}\assets"

[Run]
Filename: "{app}\netswitch-desktop.exe"; WorkingDir: "{app}"; Description: "Open Net Switch"; Flags: postinstall nowait skipifsilent runasoriginaluser

[UninstallRun]
; Inno Setup appends upgrade records to unins000.dat and replays LastList in
; reverse order. Pre-0.4 installers recorded RunOnceId "RemoveAutostart" pointing
; to {app}\runtime\node.exe without skipifdoesntexist; claiming the same
; RunOnceId first marks it done before unins000.exe reaches the retired entry.
Filename: "{cmd}"; Parameters: "/c rem"; WorkingDir: "{sys}"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveAutostart"

[Code]
var
  StageExtracted: Boolean;
  CallerChecked: Boolean;
  OriginalCallerSID: String;
  ProfilePage: TInputOptionWizardPage;
  ProfileSIDs: TArrayOfString;
  DeleteMachineData: Boolean;
  UninstallCtlPath: String;

#ifdef UpdateTestFixture
function NeedRestart: Boolean;
begin
  Result := ExpandConstant('{param:NSUPDATEREBOOT|0}') = '1';
end;
#endif

function ReadFirstTrimmedLine(const FilePath: String): String;
var
  Lines: TArrayOfString;
begin
  Result := '';
  if FileExists(FilePath) and LoadStringsFromFile(FilePath, Lines) then
    if GetArrayLength(Lines) > 0 then
      Result := Trim(Lines[0]);
end;

function EnsureStageExtracted: Boolean;
begin
  if not StageExtracted then begin
    ExtractTemporaryFiles('{tmp}\stage\*');
    StageExtracted := FileExists(ExpandConstant('{tmp}\stage\netswitchctl.exe'));
  end;
  Result := StageExtracted;
end;

function DetectOriginalCallerSID: String;
var
  ExplicitOwner, SidFile: String;
  ExitCode: Integer;
begin
  ExplicitOwner := Trim(ExpandConstant('{param:OWNER|}'));
  if ExplicitOwner <> '' then begin
    Result := ExplicitOwner;
    Exit;
  end;
  if not CallerChecked then begin
    CallerChecked := True;
    OriginalCallerSID := '';
    if EnsureStageExtracted then begin
      SidFile := ExpandConstant('{tmp}\caller-sid.txt');
      DeleteFile(SidFile);
      ExitCode := -1;
      try
        if ExecAsOriginalUser(ExpandConstant('{tmp}\stage\netswitchctl.exe'),
          'whoami --sid-out "' + SidFile + '"', ExpandConstant('{tmp}\stage'),
          SW_HIDE, ewWaitUntilTerminated, ExitCode) and (ExitCode = 0) then
          OriginalCallerSID := ReadFirstTrimmedLine(SidFile);
      except
        Log('ExecAsOriginalUser whoami unavailable; falling back to WTS session detection.');
      end;
    end;
  end;
  Result := OriginalCallerSID;
end;

procedure InitializeWizard;
var
  TargetAppDir, WizFile, CallerSID, Params, Line, Rest, ProfSID, ProfLabel, SelectedSID: String;
  Lines: TArrayOfString;
  ExitCode, I, SepPos, Count, DefaultIdx: Integer;
  IsConflict: Boolean;
begin
  ProfilePage := nil;
  SetArrayLength(ProfileSIDs, 0);
  if WizardSilent or (Trim(ExpandConstant('{param:PROFILE|}')) <> '') then
    Exit;
  TargetAppDir := WizardDirValue;
  if not FileExists(AddBackslash(TargetAppDir) + 'server.mjs') then
    Exit;
  if not EnsureStageExtracted then
    Exit;

  WizFile := ExpandConstant('{tmp}\profiles-wizard.txt');
  DeleteFile(WizFile);
  CallerSID := DetectOriginalCallerSID;
  Params := 'migrate-profiles --app-dir "' + TargetAppDir + '" --wizard-out "' + WizFile + '"';
  if CallerSID <> '' then
    Params := Params + ' --owner "' + CallerSID + '"';

  ExitCode := -1;
  if not Exec(ExpandConstant('{tmp}\stage\netswitchctl.exe'), Params,
    ExpandConstant('{tmp}\stage'), SW_HIDE, ewWaitUntilTerminated, ExitCode) then
    Exit;
  if (ExitCode <> 0) or (not LoadStringsFromFile(WizFile, Lines)) then
    Exit;

  IsConflict := False;
  SelectedSID := '';
  for I := 0 to GetArrayLength(Lines) - 1 do begin
    Line := Trim(Lines[I]);
    if Line = 'CONFLICT=1' then
      IsConflict := True
    else if Copy(Line, 1, 9) = 'SELECTED=' then
      SelectedSID := Copy(Line, 10, Length(Line) - 9);
  end;
  if not IsConflict then
    Exit;

  ProfilePage := CreateInputOptionPage(wpSelectDir,
    'Keep Net Switch settings',
    'More than one Windows account on this PC has saved Net Switch settings.',
    'Choose which account''s settings and usage history to bring into Net Switch:',
    True, False);

  Count := 0;
  DefaultIdx := 0;
  for I := 0 to GetArrayLength(Lines) - 1 do begin
    Line := Trim(Lines[I]);
    if Copy(Line, 1, 8) = 'PROFILE=' then begin
      Rest := Copy(Line, 9, Length(Line) - 8);
      SepPos := Pos('|', Rest);
      if SepPos > 1 then begin
        ProfSID := Copy(Rest, 1, SepPos - 1);
        ProfLabel := Copy(Rest, SepPos + 1, Length(Rest) - SepPos);
        SetArrayLength(ProfileSIDs, Count + 1);
        ProfileSIDs[Count] := ProfSID;
        ProfilePage.Add(ProfLabel);
        if ProfSID = SelectedSID then
          DefaultIdx := Count;
        Count := Count + 1;
      end;
    end;
  end;
  if Count > 0 then
    ProfilePage.SelectedValueIndex := DefaultIdx;
end;

function AnswerFor(const Lines: TArrayOfString; const Name: String): String;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to GetArrayLength(Lines) - 1 do
    if Pos(Name + '=', Lines[I]) = 1 then
      Result := Copy(Lines[I], Length(Name) + 2, Length(Lines[I]));
end;

procedure ShowPage(const Address: String);
var
  ExitCode: Integer;
begin
  ShellExecAsOriginalUser('open', Address, '', '', SW_SHOWNORMAL, ewNoWait, ExitCode);
end;

{ Goes on with another folder. If that exists already, Setup asks about it on
  the next click. }
function UseFolder(const Folder: String): Boolean;
begin
  WizardForm.DirEdit.Text := Folder;
  Result := not DirExists(Folder);
end;

{ Changes back the folder of Windows' own that was just refused, or says why it
  couldn't. Net Switch notes in Windows' event log what the folder had before. }
function FixFolder(const Help: String): Boolean;
var
  ErrFile, ErrMsg: String;
  ExitCode: Integer;
begin
  ErrFile := ExpandConstant('{tmp}\fix-folder.txt');
  DeleteFile(ErrFile);
  ExitCode := -1;
  Result := Exec(ExpandConstant('{tmp}\stage\netswitchctl.exe'),
    'fix-folder --app-dir "' + WizardDirValue + '" --error-out "' + ErrFile + '"',
    ExpandConstant('{tmp}\stage'), SW_HIDE, ewWaitUntilTerminated, ExitCode) and (ExitCode = 0);
  ErrMsg := ReadFirstTrimmedLine(ErrFile);
  Log(Format('netswitchctl fix-folder exit code: %d %s', [ExitCode, ErrMsg]));
  if not Result then
    if TaskDialogMsgBox('Setup couldn''t fix it', ErrMsg,
      mbError, MB_YESNO, ['Show me how to do it myself', 'Not now'], 0) = IDYES then
      ShowPage(Help);
end;

{ Asks netswitchctl whether Net Switch can run safely from the chosen folder.
  Anything but a clear no goes on, because installing checks it again. }
function FolderWillDo(const CanPickAnother: Boolean): Boolean;
var
  AnswerFile, Problem, Fix, Instead, Help, Title, OtherWay: String;
  Lines: TArrayOfString;
  ExitCode, Answer: Integer;
  Elsewhere: Boolean;
begin
  Result := True;
  if WizardSilent or not EnsureStageExtracted then
    Exit;
  AnswerFile := ExpandConstant('{tmp}\folder-answer.txt');
  DeleteFile(AnswerFile);
  if not Exec(ExpandConstant('{tmp}\stage\netswitchctl.exe'),
    'check-folder --app-dir "' + WizardDirValue + '" --wizard-out "' + AnswerFile + '"',
    ExpandConstant('{tmp}\stage'), SW_HIDE, ewWaitUntilTerminated, ExitCode) then
    Exit;
  if (ExitCode = 0) or (not LoadStringsFromFile(AnswerFile, Lines)) then
    Exit;

  Problem := AnswerFor(Lines, 'PROBLEM');
  Fix := AnswerFor(Lines, 'FIX');
  Instead := AnswerFor(Lines, 'INSTEAD');
  Help := AnswerFor(Lines, 'HELP');
  Elsewhere := (Instead <> '') and CanPickAnother;
  Log('Folder refused: ' + Problem);
  if Fix <> '' then begin
    Result := False;
    Title := 'Net Switch can''t be installed on this PC yet';
    OtherWay := 'Show me how to do it myself';
    if Elsewhere then begin
      Title := 'Net Switch can''t go in that folder yet';
      OtherWay := 'Use ' + Instead + ' instead';
    end;
    Answer := TaskDialogMsgBox(Title, Problem + #13#10#13#10 + Fix,
      mbInformation, MB_YESNOCANCEL, ['Fix it for me', OtherWay, 'Not now'], 0);
    { Another folder may need the same, and that is another question. }
    if Answer = IDYES then
      Result := FixFolder(Help) and FolderWillDo(CanPickAnother)
    else if (Answer = IDNO) and Elsewhere then
      Result := UseFolder(Instead)
    else if Answer = IDNO then
      ShowPage(Help);
  end else if Instead = '' then begin
    Result := False;
    if TaskDialogMsgBox('Net Switch can''t be installed on this PC yet', Problem,
      mbError, MB_YESNO, ['Show me how to fix it', 'Not now'], 0) = IDYES then
      ShowPage(Help);
  end else if Elsewhere then begin
    Result := False;
    if TaskDialogMsgBox('Net Switch can''t go in that folder', Problem,
      mbInformation, MB_YESNO, ['Use ' + Instead, 'Choose another folder'], 0) = IDYES then
      Result := UseFolder(Instead);
  end;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  { An upgrade has no folder page, so ask on the last page as well. }
  if (CurPageID = wpSelectDir) or (CurPageID = wpReady) then
    Result := FolderWillDo(CurPageID = wpSelectDir);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  CtlExe, AppPath, ErrFile, CallerSID, ChosenProfile, SubCmd, Params, ErrMsg: String;
  UpdateOperation, MachineData: String;
  ExitCode: Integer;
begin
  Result := '';
  NeedsRestart := False;
  if not EnsureStageExtracted then begin
    Result := 'Net Switch staging files could not be extracted.';
    Exit;
  end;

  CtlExe := ExpandConstant('{tmp}\stage\netswitchctl.exe');
  AppPath := ExpandConstant('{app}');
  ErrFile := ExpandConstant('{tmp}\install-error.txt');
  DeleteFile(ErrFile);

  CallerSID := DetectOriginalCallerSID;
  ChosenProfile := Trim(ExpandConstant('{param:PROFILE|}'));
  if (ChosenProfile = '') and (ProfilePage <> nil) and
     (ProfilePage.SelectedValueIndex >= 0) and
     (ProfilePage.SelectedValueIndex < GetArrayLength(ProfileSIDs)) then
    ChosenProfile := ProfileSIDs[ProfilePage.SelectedValueIndex];

  if FileExists(AddBackslash(AppPath) + 'server.mjs') then begin
    SubCmd := 'migrate';
    Params := 'migrate --stage-dir "' + ExpandConstant('{tmp}\stage') +
      '" --app-dir "' + AppPath +
      '" --version "{#AppVersion}" --error-out "' + ErrFile + '"';
    if ChosenProfile <> '' then
      Params := Params + ' --profile "' + ChosenProfile + '"';
  end else begin
    SubCmd := 'install';
    Params := 'install --stage-dir "' + ExpandConstant('{tmp}\stage') +
      '" --app-dir "' + AppPath +
      '" --version "{#AppVersion}" --error-out "' + ErrFile + '"';
  end;
  if CallerSID <> '' then
    Params := Params + ' --owner "' + CallerSID + '"';

  Params := Params + ' --installer "' + ExpandConstant('{srcexe}') + '"';
  UpdateOperation := Trim(ExpandConstant('{param:UPDATEOP|}'));
  MachineData := Trim(ExpandConstant('{param:DATA|}'));
  if UpdateOperation <> '' then
    Params := Params + ' --update-operation "' + UpdateOperation + '"';
  if MachineData <> '' then
    Params := Params + ' --data "' + MachineData + '"';

  ExitCode := -1;
  if not Exec(CtlExe, Params, ExpandConstant('{tmp}\stage'), SW_HIDE, ewWaitUntilTerminated, ExitCode) then begin
    Result := 'Net Switch setup helper could not be started.';
    Exit;
  end;
  Log(Format('netswitchctl %s exit code: %d', [SubCmd, ExitCode]));
  if ExitCode <> 0 then begin
    ErrMsg := ReadFirstTrimmedLine(ErrFile);
    if ErrMsg = '' then
      ErrMsg := Format('Net Switch %s failed (exit %d). No committed changes were made.', [SubCmd, ExitCode]);
    Log('PrepareToInstall failed: ' + ErrMsg);
    Result := ErrMsg;
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  CtlExe: String;
  ExitCode: Integer;
begin
  if CurStep = ssPostInstall then begin
    CtlExe := ExpandConstant('{app}\app-{#AppVersion}\netswitchctl.exe');
    if FileExists(CtlExe) then begin
      ExitCode := -1;
      Exec(CtlExe, 'harden-root --app-dir "' + ExpandConstant('{app}') + '"',
        ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ExitCode);
      Log(Format('netswitchctl harden-root exit code: %d', [ExitCode]));
    end;
  end;
end;

function FindInstalledCtl: String;
var
  AppRoot, Marker, Candidate: String;
  FindRec: TFindRec;
begin
  Result := '';
  AppRoot := ExpandConstant('{app}');
  Marker := ReadFirstTrimmedLine(AddBackslash(AppRoot) + 'current');
  if (Marker <> '') and (Copy(Marker, 1, 4) = 'app-') then begin
    Candidate := AddBackslash(AppRoot) + Marker + '\netswitchctl.exe';
    if FileExists(Candidate) then begin
      Result := Candidate;
      Exit;
    end;
  end;
  if FindFirst(AddBackslash(AppRoot) + 'app-*', FindRec) then begin
    try
      repeat
        if ((FindRec.Attributes and FILE_ATTRIBUTE_DIRECTORY) <> 0) and
           ((FindRec.Attributes and FILE_ATTRIBUTE_REPARSE_POINT) = 0) then begin
          Candidate := AddBackslash(AppRoot) + FindRec.Name + '\netswitchctl.exe';
          if FileExists(Candidate) then
            Result := Candidate;
        end;
      until not FindNext(FindRec);
    finally
      FindClose(FindRec);
    end;
  end;
end;

procedure RemoveManagedAppFiles;
var
  AppRoot, Target: String;
  FindRec: TFindRec;
begin
  AppRoot := ExpandConstant('{app}');
  { DelTree, because DeleteFile leaves a read-only file behind. }
  DelTree(AddBackslash(AppRoot) + 'current', False, True, False);
  DelTree(AddBackslash(AppRoot) + 'netswitch-desktop.exe', False, True, False);
  { One that was still open when an installer replaced it. }
  DelTree(AddBackslash(AppRoot) + 'netswitch-desktop.exe.*.old', False, True, False);
  if DirExists(AddBackslash(AppRoot) + 'updates') then
    DelTree(AddBackslash(AppRoot) + 'updates', True, True, True);
  if FindFirst(AddBackslash(AppRoot) + 'app-*', FindRec) then begin
    try
      repeat
        if ((FindRec.Attributes and FILE_ATTRIBUTE_DIRECTORY) <> 0) and
           ((FindRec.Attributes and FILE_ATTRIBUTE_REPARSE_POINT) = 0) and
           (FindRec.Name <> '.') and (FindRec.Name <> '..') then begin
          Target := AddBackslash(AppRoot) + FindRec.Name;
          DelTree(Target, True, True, True);
        end;
      until not FindNext(FindRec);
    finally
      FindClose(FindRec);
    end;
  end;
end;

{ Windows' own quiet uninstall, which winget uses, runs /SILENT without
  /SUPPRESSMSGBOXES. A SuppressibleMsgBox would still wait for a click there. }
function UninstallMsgBox(const Text: String; const Typ: TMsgBoxType; const Buttons, QuietAnswer: Integer): Integer;
begin
  if UninstallSilent then begin
    Log(Format('Quiet, so nobody was asked (answer %d): %s', [QuietAnswer, Text]));
    Result := QuietAnswer;
  end else
    Result := MsgBox(Text, Typ, Buttons);
end;

{ Runs one step of the uninstall and logs how it went. }
function UninstallStep(const Command, Arguments: String): Boolean;
var
  ErrFile: String;
  ExitCode: Integer;
begin
  ExitCode := -1;
  ErrFile := ExpandConstant('{tmp}\') + Command + '-error.txt';
  DeleteFile(ErrFile);
  Result := Exec(UninstallCtlPath, Command + Arguments + ' --error-out "' + ErrFile + '"',
    ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ExitCode) and (ExitCode = 0);
  Log(Format('Net Switch %s result: %d %s', [Command, ExitCode, ReadFirstTrimmedLine(ErrFile)]));
end;

{ Windows asks "Are you sure" only after this, so it must not change anything. }
function InitializeUninstall: Boolean;
var
  SrcCtl: String;
begin
  Result := False;
  SrcCtl := FindInstalledCtl;
  if SrcCtl = '' then begin
    Log('Cannot locate netswitchctl.exe under {app}.');
    UninstallMsgBox('Some of Net Switch''s files are missing, so it can''t be uninstalled yet. Run the Net Switch installer again, then uninstall it.', mbError, MB_OK, IDOK);
    Exit;
  end;
  UninstallCtlPath := ExpandConstant('{tmp}\netswitchctl.exe');
  if not CopyFile(SrcCtl, UninstallCtlPath, False) then begin
    Log('Failed to copy netswitchctl.exe to {tmp}.');
    UninstallMsgBox('Net Switch could not prepare the uninstaller helper. No files have been removed.', mbError, MB_OK, IDOK);
    Exit;
  end;
  Result := True;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  UndoSettings: Boolean;
  Question: String;
begin
  if CurUninstallStep = usUninstall then begin
    { Ask everything first, so nobody has to wait for a second question. }
    UndoSettings := UninstallMsgBox('Undo the Windows settings Net Switch changed (connection priority, keeping Wi-Fi on with the cable)?',
      mbConfirmation, MB_YESNO or MB_DEFBUTTON1, IDYES) = IDYES;
    Question := 'Also delete your lines, app choices and usage?' + #13#10#13#10 +
      'If you might install Net Switch again, choose No and everything will be as you left it.';
    if not UndoSettings then
      Question := Question + ' If you choose Yes, those Windows settings can''t be undone later.';
    DeleteMachineData := UninstallMsgBox(Question, mbConfirmation, MB_YESNO or MB_DEFBUTTON2, IDNO) = IDYES;

    if not UninstallStep('uninstall', ' --app-dir "' + ExpandConstant('{app}') + '"') then begin
      UninstallMsgBox('Net Switch couldn''t be uninstalled completely, and its files are still there. Restart your PC, then uninstall it again.', mbError, MB_OK, IDOK);
      Abort;
    end;
    if UndoSettings then
      if not UninstallStep('restore-windows', '') then begin
        { Never delete the undo record after a failed restore. }
        DeleteMachineData := False;
        UninstallMsgBox('Windows settings could not be fully restored. Your undo record is kept in ' +
          ExpandConstant('{commonappdata}\Net Switch') +
          '. Reinstall Net Switch to retry restoring them.', mbError, MB_OK, IDOK);
      end;
    RemoveManagedAppFiles;
  end;
  if (CurUninstallStep = usPostUninstall) and DeleteMachineData then begin
    if not UninstallStep('cleanup-machine-data', '') and DirExists(ExpandConstant('{commonappdata}\Net Switch')) then
      UninstallMsgBox('Some Net Switch machine data could not be deleted from ' + ExpandConstant('{commonappdata}\Net Switch') + '.', mbError, MB_OK, IDOK);
    { User settings and logs in AppData\Local\Net Switch are always retained. }
  end;
end;
