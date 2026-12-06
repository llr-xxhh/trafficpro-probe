# 只停本目录下的进程（python/pythonw/tshark-live），不误杀其他版本
$root = $PSScriptRoot
Get-CimInstance Win32_Process | Where-Object {
    $_.ExecutablePath -and
    $_.ExecutablePath.StartsWith($root, [StringComparison]::OrdinalIgnoreCase) -and
    $_.Name -match 'python|tshark-live'
} | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
