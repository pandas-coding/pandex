<#
.SYNOPSIS
Registers (or removes) the Pandex Native Messaging host for the current
Windows user. No administrator rights are required: everything lives under
HKCU and %LOCALAPPDATA%.

.DESCRIPTION
Copies pandex-native-host.exe next to this script into -InstallDir, renders
the Chrome/Firefox manifests with the installed exe path, and points the
per-browser NativeMessagingHosts registry keys at them. The extension IDs
are pinned: the Chromium manifest key fixes the unpacked extension ID and
the Firefox manifest carries browser_specific_settings.gecko.id.

.EXAMPLE
pwsh -File register-host.ps1
pwsh -File register-host.ps1 -HostExe C:\src\pandex\target\release\pandex-native-host.exe
pwsh -File register-host.ps1 -Uninstall
#>
[CmdletBinding()]
param(
  [string]$HostExe = (Join-Path $PSScriptRoot 'pandex-native-host.exe'),
  [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'Pandex\browser'),
  [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'
$hostName = 'com.pandex.app.browser'
# Chrome/Chromium/Edge share the chrome-extension:// origin manifest;
# Firefox matches on the gecko add-on id instead.
$roots = [ordered]@{
  'Google\Chrome'  = 'chrome'
  'Chromium'       = 'chrome'
  'Microsoft\Edge' = 'chrome'
  'Mozilla'        = 'firefox'
}

function Get-HostKey([string]$root) { "HKCU:\Software\$root\NativeMessagingHosts\$hostName" }

if ($Uninstall) {
  foreach ($root in $roots.Keys) {
    $key = Get-HostKey $root
    if (Test-Path $key) {
      Remove-Item $key -Force
      Write-Host "Removed $key"
    }
  }
  foreach ($file in 'pandex-native-host.exe', "$hostName.chrome.json", "$hostName.firefox.json") {
    $path = Join-Path $InstallDir $file
    if (Test-Path $path) { Remove-Item $path -Force }
  }
  if ((Test-Path $InstallDir) -and -not (Get-ChildItem $InstallDir)) {
    Remove-Item $InstallDir -Force
  }
  Write-Host 'Pandex browser host unregistered.'
  return
}

$exe = Resolve-Path -LiteralPath $HostExe
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$installedExe = Join-Path $InstallDir 'pandex-native-host.exe'
Copy-Item -LiteralPath $exe.Path -Destination $installedExe -Force

# Native Messaging requires an absolute exe path; JSON-escape the backslashes.
$escaped = $installedExe.Replace('\', '\\')
foreach ($kind in 'chrome', 'firefox') {
  $template = Join-Path $PSScriptRoot "$hostName.$kind.json"
  $manifest = (Get-Content -LiteralPath $template -Raw).Replace('{HOST_PATH}', $escaped)
  $null = $manifest | ConvertFrom-Json  # fail fast on a broken render
  $target = Join-Path $InstallDir "$hostName.$kind.json"
  [IO.File]::WriteAllText($target, $manifest)  # UTF-8 without BOM
}

foreach ($root in $roots.Keys) {
  $kind = $roots[$root]
  $key = Get-HostKey $root
  New-Item -Path $key -Force | Out-Null
  $manifestPath = Join-Path $InstallDir "$hostName.$kind.json"
  Set-ItemProperty -Path $key -Name '(default)' -Value $manifestPath
  Write-Host "Registered $key -> $manifestPath"
}
Write-Host "Pandex browser host installed to $InstallDir"
