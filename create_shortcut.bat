@echo off
rem Rebuild the TrafficPro desktop shortcut (.lnk with icon -> start_web.bat)
rem This file is pure ASCII on purpose: cmd.exe parses .bat as GBK,
rem UTF-8 Chinese text would garble and break the script.

set "DESK=%USERPROFILE%\Desktop"
if exist "%DESK%\TrafficPro.url" del "%DESK%\TrafficPro.url"
if exist "%DESK%\TrafficPro.lnk" del "%DESK%\TrafficPro.lnk"

powershell -NoProfile -Command ^
  "$desk = [Environment]::GetFolderPath('Desktop');" ^
  "$ws = New-Object -ComObject WScript.Shell;" ^
  "$lnk = $ws.CreateShortcut((Join-Path $desk 'TrafficPro.lnk'));" ^
  "$lnk.TargetPath = '%~dp0start_web.bat';" ^
  "$lnk.WorkingDirectory = '%~dp0';" ^
  "$lnk.IconLocation = '%~dp0TrafficPro.ico,0';" ^
  "$lnk.Description = 'TrafficPro';" ^
  "$lnk.Save()"

if exist "%DESK%\TrafficPro.lnk" (
  echo [OK] Desktop shortcut created: TrafficPro
) else (
  echo [!] Shortcut not found - press F5 on desktop, then run again.
)
pause
