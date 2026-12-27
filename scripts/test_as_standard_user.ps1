# CI only: creates a local account without administrator rights and runs the permission tests as it.
$ErrorActionPreference = "Stop"
if (-not $env:CI) { throw "This changes local accounts, it is meant for a CI machine only." }

Rename-LocalUser -Name Guest -NewName Gast
$password = ConvertTo-SecureString ([guid]::NewGuid().ToString() + "aA1!") -AsPlainText -Force
New-LocalUser -Name pgwtest -Password $password | Out-Null
Add-LocalGroupMember -SID S-1-5-32-545 -Member pgwtest
$credential = [pscredential]::new("$env:COMPUTERNAME\pgwtest", $password)

$work = "C:\pgw-standard-user"
New-Item -ItemType Directory $work | Out-Null
git archive --format=zip -o "$work\source.zip" HEAD
Expand-Archive "$work\source.zip" "$work\source"
Copy-Item (Get-Command uv).Source "$work\uv.exe"
icacls $work /grant "pgwtest:(OI)(CI)F" /T /Q | Out-Null

# Start-Process hands over this account's environment, so everything personal is set again
@'
$ErrorActionPreference = "Stop"
$env:USERPROFILE = "C:\Users\pgwtest"; $env:HOME = $env:USERPROFILE
$env:LOCALAPPDATA = "$env:USERPROFILE\AppData\Local"; $env:APPDATA = "$env:USERPROFILE\AppData\Roaming"
$env:TEMP = "$env:LOCALAPPDATA\Temp"; $env:TMP = $env:TEMP
$env:UV_CACHE_DIR = "C:\pgw-standard-user\cache"; $env:UV_PYTHON_INSTALL_DIR = "C:\pgw-standard-user\python"
$env:PGW_TEST_STANDARD_USER = "1"
Set-Location C:\pgw-standard-user\source
whoami; whoami /priv
..\uv.exe sync --locked --group proxy --managed-python --python 3.12
if ($LASTEXITCODE -ne 0) { exit 1 }
..\uv.exe run --locked pytest -q -rs tests/unit/test_windows_acl.py tests/unit/test_locations.py tests/unit/test_vault.py tests/integration/test_cli.py
if ($LASTEXITCODE -ne 0) { exit 1 }
"passed" | Out-File -Encoding ascii C:\pgw-standard-user\passed.txt
'@ | Set-Content "$work\run.ps1"

Start-Process pwsh -Credential $credential -LoadUserProfile -Wait -WorkingDirectory $work `
  -ArgumentList "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", "& $work\run.ps1 *> $work\log.txt"
Get-Content "$work\log.txt"
if (-not (Select-String -Path "$work\log.txt" -Pattern "\\pgwtest$" -Quiet)) { throw "not run as pgwtest" }
if (Select-String -Path "$work\log.txt" -Pattern "^SeRestorePrivilege" -Quiet) { throw "pgwtest is an administrator" }
# written only after pytest has ended without an error
if (-not (Test-Path "$work\passed.txt")) { throw "tests failed or did not run" }
