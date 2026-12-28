; PowerAuth Desktop Authenticator
; Copyright 2026 Wultra s.r.o.
;
; Licensed under the Apache License, Version 2.0 (the "License");
; you may not use this file except in compliance with the License.
; You may obtain a copy of the License at
;
; http://www.apache.org/licenses/LICENSE-2.0
;
; Unless required by applicable law or agreed to in writing, software
; distributed under the License is distributed on an "AS IS" BASIS,
; WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
; See the License for the specific language governing permissions and
; limitations under the License.

; Compile via package.py with the staged Windows directory as the working directory.
Unicode true
RequestExecutionLevel user
SetCompressor zlib
CRCCheck force
AllowSkipFiles off
ManifestDPIAware true
!include "MUI2.nsh"
!include "x64.nsh"
!include "${WORK}/payload.nsh"

!define ARP "Software\Microsoft\Windows\CurrentVersion\Uninstall\${PACKAGE}"
!define HOME "$LOCALAPPDATA\Programs\${PACKAGE}"
!define APP "$INSTDIR\Wultra Authenticator.exe"
!define MENU "$SMPROGRAMS\${PRODUCT}.lnk"
Name "${PRODUCT}"
OutFile "${WORK}/Authenticator.exe"
InstallDir "${HOME}"
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "${PRODUCT}"
VIAddVersionKey "FileDescription" "${PRODUCT} Setup"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "CompanyName" "${VENDOR}"
VIAddVersionKey "LegalCopyright" "${VENDOR}"
!define MUI_ICON "app.ico"
!define MUI_UNICON "app.ico"
!ifdef SCHEME
  !define MUI_WELCOMEPAGE_TEXT "Setup installs ${PRODUCT} ${VERSION} for your Windows account and registers ${SCHEME}:// browser links.$\r$\n$\r$\nClose the app first. If you registered links with a portable version, run its Unregister browser links.cmd before continuing."
!else
  !define MUI_WELCOMEPAGE_TEXT "Setup installs ${PRODUCT} ${VERSION} for your Windows account. Close the app before continuing."
!endif
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!define MUI_UNCONFIRMPAGE_TEXT_TOP "Close ${PRODUCT} before uninstalling. Setup removes the program and its own shortcuts and associations. Local activation data and your deployment profile are preserved."
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_UNPAGE_FINISH
!insertmacro MUI_LANGUAGE "English"

!macro StopWithError message
  MessageBox MB_OK|MB_ICONSTOP "${message}" /SD IDOK
  SetErrorLevel 1
  Abort
!macroend

; Limit setup and removal to the same fixed per-user folder, even with /D or _?=.
!macro Initialize
  ${IfNot} ${RunningX64}
    !insertmacro StopWithError "This application requires 64-bit Windows."
  ${EndIf}
  SetRegView 64
  SetShellVarContext current
  StrCpy $INSTDIR "${HOME}"
  System::Call 'kernel32::CreateMutexW(p 0, i 0, w "Local\${PACKAGE}.setup") p.r0 ?e'
  Pop $1
  ${If} $0 = 0
  ${OrIf} $1 = 183
    !insertmacro StopWithError "Another setup is running or could not be checked."
  ${EndIf}
!macroend

Function .onInit
  !insertmacro Initialize
FunctionEnd

Function un.onInit
  !insertmacro Initialize
FunctionEnd

Var Started
; TODO(review): Test signed upgrades with a competing URL handler on a Windows desktop.
Section "Install"
  ; Do not merge an unknown installation or overlay a portable copy.
  ReadRegStr $0 HKCU "${ARP}" "UninstallString"
  ${If} $0 != ""
  ${OrIf} ${FileExists} "$INSTDIR\*.*"
  ${OrIf} ${FileExists} "${MENU}"
    !insertmacro StopWithError "This installation location or Start menu entry is already in use. Uninstall the existing copy from Installed apps before installing again. Your activation will be kept."
  ${EndIf}
  StrCpy $Started 1
  ClearErrors
  !insertmacro InstallFiles
  SetOutPath "$INSTDIR"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  CreateShortcut "${MENU}" "${APP}"
  WriteRegStr HKCU "${ARP}" "DisplayName" "${PRODUCT}"
  WriteRegStr HKCU "${ARP}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${ARP}" "Publisher" "${VENDOR}"
  WriteRegStr HKCU "${ARP}" "DisplayIcon" "${APP}"
  WriteRegStr HKCU "${ARP}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${ARP}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKCU "${ARP}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegDWORD HKCU "${ARP}" "EstimatedSize" ${SIZE_KB}
  WriteRegDWORD HKCU "${ARP}" "NoRepair" 1
  WriteRegDWORD HKCU "${ARP}" "NoModify" 1
  IfErrors failed
  !ifdef SCHEME
    ; The launcher claims an unused scheme and checks existing ownership atomically.
    DetailPrint "Registering ${SCHEME}:// for this account"
    ExecWait '"${APP}" --install-links' $0
    IfErrors failed
    ${If} $0 != 0
      Call Rollback
      !insertmacro StopWithError "Cannot register ${SCHEME}://. If a portable copy owns it, run its Unregister browser links.cmd first. Setup has been cancelled."
    ${EndIf}
  !endif
  StrCpy $Started 0
  Goto done
  failed:
    Call Rollback
    !insertmacro StopWithError "Setup could not complete the installation. Check available space and permissions."
  done:
SectionEnd

; An extraction error can stop NSIS directly, before our own error labels.
Function .onInstFailed
  ${If} $Started == 1
    Call Rollback
  ${EndIf}
FunctionEnd

Function Rollback
  StrCpy $Started 0
  SetOutPath "$TEMP"
  DeleteRegKey HKCU "${ARP}"
  Delete "${MENU}"
  !insertmacro RemoveFiles
  !insertmacro RemoveFolders
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
FunctionEnd

Section "Uninstall"
  ReadRegStr $0 HKCU "${ARP}" "InstallLocation"
  ${If} $0 != $INSTDIR
    !insertmacro StopWithError "This copy is not installed for the current Windows user."
  ${EndIf}
  ; Check mapped JVM before making any changes. A failed removal can be retried.
  ${If} ${FileExists} "$INSTDIR\runtime\bin\server\jvm.dll"
    System::Call 'kernel32::CreateFileW(w "$INSTDIR\runtime\bin\server\jvm.dll", i 0x40000000, i 0, p 0, i 3, i 0, p 0) p.r0'
    ${If} $0 = -1
      !insertmacro StopWithError "Close ${PRODUCT} and try uninstalling again."
    ${EndIf}
    System::Call 'kernel32::CloseHandle(p r0)'
  ${EndIf}
  !ifdef SCHEME
    ; Check both values so an association taken over by another installation survives.
    ; This also works if the application launcher was deleted before uninstall.
    !define CLASS "Software\Classes\${SCHEME}"
    ReadRegStr $0 HKCU "${CLASS}" "AuthenticatorPath"
    ReadRegStr $1 HKCU "${CLASS}\shell\open\command" ""
    ${If} $0 == "${APP}"
    ${AndIf} $1 == '"${APP}" --open-link "%1"'
      ClearErrors
      DeleteRegKey HKCU "${CLASS}"
      ${If} ${Errors}
        !insertmacro StopWithError "Could not remove the browser link registration. Check permissions and try again."
      ${EndIf}
      System::Call 'shell32::SHChangeNotify(i 0x08000000, i 0, p 0, p 0)'
    ${EndIf}
  !endif
  SetOutPath "$TEMP"
  ClearErrors
  !insertmacro RemoveFiles
  ${If} ${Errors}
    !insertmacro StopWithError "Some files are still in use. Close the app and run uninstall again."
  ${EndIf}
  !insertmacro RemoveFolders
  Delete "${MENU}"
  ClearErrors
  DeleteRegKey HKCU "${ARP}"
  ${If} ${Errors}
    !insertmacro StopWithError "Windows could not remove the Installed apps entry. Check permissions and try again."
  ${EndIf}
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
SectionEnd
