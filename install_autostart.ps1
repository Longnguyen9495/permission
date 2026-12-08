$ErrorActionPreference = 'Stop'
$projectRoot = $PSScriptRoot

# Use the same Python installation for the console check and hidden runner.
$python = Get-Command py -ErrorAction SilentlyContinue
if ($python) {
    $pythonPath = & $python.Source -3 -c 'import sys; print(sys.executable)'
} else {
    $pythonPath = & python -c 'import sys; print(sys.executable)'
}
if ($LASTEXITCODE -ne 0) { throw 'Python is unavailable.' }
& $pythonPath -c 'import sys, sqlite3, ssl; assert sys.version_info >= (3, 10), "Python 3.10+ is required"'
if ($LASTEXITCODE -ne 0) { throw 'Python dependency check failed.' }
$pythonWindowless = Join-Path (Split-Path $pythonPath) 'pythonw.exe'
if (-not (Test-Path -LiteralPath $pythonWindowless)) {
    throw "Missing windowless Python executable: $pythonWindowless"
}

$startup = [Environment]::GetFolderPath('Startup')
$shortcutPath = Join-Path $startup 'Permission Lab Dashboard.lnk'
$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($shortcutPath)
$shortcut.TargetPath = $pythonWindowless
$shortcut.Arguments = '"' + (Join-Path $projectRoot 'start_background.py') + '"'
$shortcut.WorkingDirectory = $projectRoot
$shortcut.Description = 'Start Permission Lab Dashboard at Windows sign-in'
$shortcut.WindowStyle = 7
$shortcut.Save()
Write-Output "Installed for the current Windows user: $shortcutPath"
Write-Output "Startup log: $env:LOCALAPPDATA\PermissionLab\dashboard.log"
