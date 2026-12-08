; SPDX-License-Identifier: AGPL-3.0-or-later
; SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
;
; Inno Setup script of OpenAV-Setup.exe, the full TEST installation with every prebuilt part
; (D-480): the programs, the AMSI provider, the harmless simulators and the test-signed kernel
; drivers (minifilter and disk filter in enforce mode, the early-launch driver with the service
; running protected). Built only by .github/workflows/package.yml:
;
;   ISCC.exe /DStage=<staged folder> /DAppVersion=<version> /O<output folder> tools\windows\openav-setup.iss
;
; The staged folder mirrors the repository: tools\windows\, driver\vm\, dist\OpenAV\,
; dist\test-tools\, dist\openav-driver\, dist\openav-elam\, the licences and the test guides.
; Setup copies it to C:\ProgramData\OpenAV-Setup and runs tools\windows\install-full.ps1 there
; (test signing first: one restart, after which the installation continues by itself at the next
; sign-in). The test drivers need test-signing mode, which needs Secure Boot off: test machines
; and virtual machines only.

#ifndef Stage
  #error Pass /DStage=<staged folder>
#endif
#ifndef AppVersion
  #error Pass /DAppVersion=<version>
#endif

[Setup]
AppId={{6F1D5C2E-6A5B-4C1E-9E61-0A3D7C2B9F40}
AppName=OpenAV (full test installation)
AppVersion={#AppVersion}
AppPublisher=OpenAV project
AppPublisherURL=https://github.com/Bekir5959/OpenAV
DefaultDirName={commonappdata}\OpenAV-Setup
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
LicenseFile={#Stage}\LICENSE
OutputBaseFilename=OpenAV-Setup
Compression=lzma2
SolidCompression=yes
SetupLogging=yes
UninstallDisplayName=OpenAV (full test installation)
CloseApplications=no

[Messages]
WelcomeLabel2=This installs OpenAV {#AppVersion} with every component, including the test-signed kernel drivers.%n%nTest-signed drivers need Windows test-signing mode, which needs Secure Boot off. Use a test computer or a virtual machine only.%n%nIf test signing is off, Setup turns it on and asks for one restart; the installation then continues by itself when you sign in again.

[Files]
Source: "{#Stage}\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion

[UninstallRun]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; \
  Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\tools\windows\uninstall.ps1"""; \
  WorkingDir: "{app}"; Flags: waituntilterminated; RunOnceId: "OpenAVUninstall"

[UninstallDelete]
Type: files; Name: "{app}\install-result.txt"

[Code]
var
  RestartNeeded: Boolean;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
  Params: String;
begin
  if CurStep <> ssPostInstall then
    exit;
  Params := '-NoProfile -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}\tools\windows\install-full.ps1') +
    '" -ResumeAfterRestart -DriverPackage "' + ExpandConstant('{app}\dist\openav-driver') +
    '" -PrebuiltElam "' + ExpandConstant('{app}\dist\openav-elam') + '"';
  WizardForm.StatusLabel.Caption := 'Installing OpenAV: services, drivers and script scanning...';
  if not Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), Params, ExpandConstant('{app}'),
      SW_SHOW, ewWaitUntilTerminated, ResultCode) then
  begin
    SuppressibleMsgBox('PowerShell could not be started (' + SysErrorMessage(ResultCode) + ').', mbCriticalError, MB_OK, IDOK);
    exit;
  end;
  // Suppressible message boxes: a silent run (/SUPPRESSMSGBOXES) must never wait for a click.
  // The script's exit code, for silent runs (the installer workflow's acceptance reads it).
  SaveStringToFile(ExpandConstant('{app}\install-result.txt'), IntToStr(ResultCode), False);
  case ResultCode of
    0:
      RestartNeeded := True;
    3:
      begin
        RestartNeeded := True;
        SuppressibleMsgBox('Test-signing mode was turned on. Restart Windows now; after the restart, sign in with the same account and the installation continues by itself in a PowerShell window.', mbInformation, MB_OK, IDOK);
      end;
    2:
      SuppressibleMsgBox('Secure Boot is on, so Windows will not load the test-signed drivers. Turn Secure Boot off in the firmware (for a Hyper-V VM: Settings > Security > clear "Enable Secure Boot"), start Windows and run OpenAV-Setup.exe again.', mbError, MB_OK, IDOK);
  else
    SuppressibleMsgBox('The installation script failed (exit code ' + IntToStr(ResultCode) + '). Its log is %TEMP%\openav-install-<time>.log; the files stay in ' + ExpandConstant('{app}') + ', where you can run tools\windows\install-full.ps1 again.', mbError, MB_OK, IDOK);
  end;
end;

function NeedRestart(): Boolean;
begin
  Result := RestartNeeded;
end;
