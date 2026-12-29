; Extra steps for the Tauri NSIS installer (bundle.windows.nsis.installerHooks).

; "Start with Windows" (see src/autostart.rs): the command under Run, and the
; on/off switch Task Manager keeps under StartupApproved\Run.
!define PD_RUN_KEY "Software\Microsoft\Windows\CurrentVersion\Run"
!define PD_SWITCH_KEY "Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"

; Invite links (see src/invite.rs): Windows opens peerdesk:// with PeerDesk.
!define PD_LINK_KEY "Software\Classes\peerdesk"

; Register the entry once, switched off, so it is listed in Task Manager from
; the start. Reinstalls and updates keep the user's switch and only point the
; command at this install.
!macro NSIS_HOOK_POSTINSTALL
  Push $0
  ReadRegStr $0 HKCU "${PD_RUN_KEY}" "PeerDesk"
  ${If} $0 == ""
    WriteRegBin HKCU "${PD_SWITCH_KEY}" "PeerDesk" 030000000000000000000000
  ${EndIf}
  WriteRegStr HKCU "${PD_RUN_KEY}" "PeerDesk" '"$INSTDIR\${MAINBINARYNAME}.exe" --autostart'
  WriteRegStr HKCU "${PD_LINK_KEY}" "" "URL:PeerDesk"
  WriteRegStr HKCU "${PD_LINK_KEY}" "URL Protocol" ""
  WriteRegStr HKCU "${PD_LINK_KEY}\DefaultIcon" "" '"$INSTDIR\${MAINBINARYNAME}.exe",0'
  WriteRegStr HKCU "${PD_LINK_KEY}\shell\open\command" "" '"$INSTDIR\${MAINBINARYNAME}.exe" --open "%1"'
  Pop $0
!macroend

; Uninstall: drop these so nothing points at a deleted program.
; Updates run the uninstaller with /UPDATE and keep them.
!macro NSIS_HOOK_PREUNINSTALL
  ${If} $UpdateMode <> 1
    DeleteRegValue HKCU "${PD_RUN_KEY}" "PeerDesk"
    DeleteRegValue HKCU "${PD_SWITCH_KEY}" "PeerDesk"
    DeleteRegKey HKCU "${PD_LINK_KEY}"
    ; Full access (see src/admin.rs): its helper sits in Program Files, so
    ; Windows asks before it goes.
    ${If} ${FileExists} "$PROGRAMFILES64\PeerDesk Admin\*.txt"
      ExecShellWait "runas" "$INSTDIR\${MAINBINARYNAME}.exe" "--admin-remove" SW_HIDE
    ${EndIf}
  ${EndIf}
!macroend
