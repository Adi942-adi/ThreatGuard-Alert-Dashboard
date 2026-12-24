@echo off
cd /d "%~dp0"
echo Folder: %~dp0 > stop_output.txt
powershell -NoProfile -Command ^
    "$folder = '%~dp0'; if ($folder.EndsWith('\')) { $folder = $folder.Substring(0, $folder.Length-1) }; ^
    $procs = Get-CimInstance Win32_Process | Where-Object { ($_.Name -eq 'pythonw.exe' -or $_.Name -eq 'python.exe') -and $_.CommandLine -like '*guard.py*' -and $_.ExecutablePath -like \"*$folder*\" }; ^
    if ($procs) { $procs | ForEach-Object { Write-Host \"Stopping PID $($_.ProcessId)\"; Stop-Process -Id $_.ProcessId -Force }; Write-Host 'Threat Guard stopped.' } else { Write-Host 'Threat Guard not running.' }" >> stop_output.txt 2>&1
pause