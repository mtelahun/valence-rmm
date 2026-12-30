$ErrorActionPreference = 'Continue'; $ProgressPreference = 'SilentlyContinue'
$out = 'C:\try\out.txt'
function Say($t) { Add-Content $out $t -Encoding UTF8 }
trap { Say "SCRIPT ERROR: $_" ; continue }
$arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'x64' }
function Locate {
  Get-ChildItem "$env:ProgramW6432\WindowsApps" -Directory -Filter "Microsoft.DesktopAppInstaller_*_${arch}__8wekyb3d8bbwe" |
    Where-Object { Test-Path "$($_.FullName)\winget.exe" } |
    Sort-Object { [version]($_.Name.Split('_')[1]) } | Select-Object -Last 1 | ForEach-Object { "$($_.FullName)\winget.exe" }
}
# Output is read as raw bytes, as the Agent does.
function Run([string]$exe, [string]$arguments, [int]$lines = 12) {
  Say "> winget $arguments"
  $s = Get-Date
  try {
    $p = Start-Process $exe $arguments -NoNewWindow -PassThru -RedirectStandardOutput C:\try\o.bin -RedirectStandardError C:\try\e.bin
    $null = $p.Handle
    if (-not $p.WaitForExit(300000)) { $p.Kill(); Say '[TIMED OUT after 300 s]' }
    $o = [IO.File]::ReadAllText('C:\try\o.bin', [Text.Encoding]::UTF8); $e = [IO.File]::ReadAllText('C:\try\e.bin', [Text.Encoding]::UTF8)
    $rows = $o -split "`n"
    Say ("[exit 0x{0:X8}, {1:N0} s, stdout {2} lines, longest {3}, has CR redraws {4}, stderr {5} chars]" -f $p.ExitCode, ((Get-Date) - $s).TotalSeconds, $rows.Count, ($rows | ForEach-Object Length | Measure-Object -Max).Maximum, ($o -match "`r[^`n]"), $e.Length)
    $rows | Select-Object -First $lines | ForEach-Object { Say ('  |' + ($_ -replace "`r", '<CR>')) }
    if ($rows.Count -gt $lines) { Say '  ...'; $rows | Select-Object -Last 3 | ForEach-Object { Say ('  |' + ($_ -replace "`r", '<CR>')) } }
  } catch { Say "could not run: $_" }
  Say ''
}
$common = '--source winget --accept-source-agreements --disable-interactivity'
function Searches($w) {
  Run $w '--version'
  Run $w "search --query git $common --count 50" 14
  Run $w "search --query 7zip $common --count 50"
  Run $w "search --query zzz-no-such-app $common --count 50"
  Run $w "search --query `"visual studio`" $common --count 50" 8
  Run $w "upgrade $common"
  Run $w "show --id 7zip.7zip --exact $common" 5
}
Say "$(whoami) $((Get-CimInstance Win32_OperatingSystem).Caption) $([Environment]::OSVersion.Version) $arch"
Say "USERPROFILE=$env:USERPROFILE"
$w = Locate; Say "### as the image comes: $w"
Get-AppxProvisionedPackage -Online | Where-Object DisplayName -match 'DesktopAppInstaller|VCLibs|WindowsAppRuntime' | ForEach-Object { Say "provisioned: $($_.PackageName)" }
if ($w) { Searches $w }

Say '### App Installer taken away'
Get-AppxProvisionedPackage -Online | Where-Object DisplayName -eq 'Microsoft.DesktopAppInstaller' | ForEach-Object { try { Remove-AppxProvisionedPackage -Online -PackageName $_.PackageName -ErrorAction Stop | Out-Null; Say "deprovisioned $($_.PackageName)" } catch { Say "deprovision: $_" } }
Get-AppxPackage -AllUsers Microsoft.DesktopAppInstaller | ForEach-Object { try { Remove-AppxPackage -AllUsers -Package $_.PackageFullName -ErrorAction Stop; Say "removed $($_.PackageFullName)" } catch { Say "remove: $_" } }
Start-Sleep 5; Say "located now: $(Locate)"

Say '### provisioned from the release'
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'
$base = 'https://github.com/microsoft/winget-cli/releases/download/v1.30.320'; $d = 'C:\try\bundle'; mkdir $d | Out-Null
foreach ($f in 'Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.msixbundle', 'Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.txt', 'e53e159d00e04f729cc2180cffd1c02e_License1.xml', 'DesktopAppInstaller_Dependencies.zip', 'DesktopAppInstaller_Dependencies.txt', 'DesktopAppInstaller_Dependencies.json') { Invoke-WebRequest "$base/$f" -OutFile "$d\$f" -UseBasicParsing }
Say (Get-Content "$d\DesktopAppInstaller_Dependencies.json" -Raw)
foreach ($n in @(@('Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.msixbundle', 'Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.txt'), @('DesktopAppInstaller_Dependencies.zip', 'DesktopAppInstaller_Dependencies.txt'))) {
  Say "$($n[0]): SHA-256 matches the published one: $((Get-FileHash "$d\$($n[0])").Hash -eq (Get-Content "$d\$($n[1])" -Raw).Trim())"
}
Expand-Archive "$d\DesktopAppInstaller_Dependencies.zip" "$d\deps"
Get-ChildItem "$d\deps" -Recurse -File | ForEach-Object { Say "  $($_.FullName.Substring($d.Length + 1)) $($_.Length)" }
$deps = Get-ChildItem "$d\deps\$arch" -Recurse -File -Include *.appx, *.msix | ForEach-Object FullName
foreach ($f in @("$d\Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.msixbundle") + $deps) { $g = Get-AuthenticodeSignature $f; Say "signature $(Split-Path $f -Leaf): $($g.Status) $($g.SignerCertificate.Subject)" }
$s = Get-Date
try {
  $r = Add-AppxProvisionedPackage -Online -PackagePath "$d\Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.msixbundle" -LicensePath "$d\e53e159d00e04f729cc2180cffd1c02e_License1.xml" -DependencyPackagePath $deps -ErrorAction Stop
  Say ("provisioned in {0:N0} s, restart needed: {1}" -f ((Get-Date) - $s).TotalSeconds, $r.RestartNeeded)
} catch { Say ("provisioning FAILED after {0:N0} s: {1} (0x{2:X8})" -f ((Get-Date) - $s).TotalSeconds, $_, $_.Exception.HResult) }
$w = Locate; Say "located: $w"
Get-AppxPackage -AllUsers Microsoft.DesktopAppInstaller | ForEach-Object { Say "package $($_.PackageFullName) users: $(($_.PackageUserInformation | ForEach-Object { "$_" }) -join '; ')" }
if ($w) {
  Searches $w
  Run $w "install --id 7zip.7zip --exact --silent --scope machine $common"
  Run $w "list --id 7zip.7zip --exact --accept-source-agreements --disable-interactivity"
  Run $w "uninstall --id 7zip.7zip --exact --silent $common"
}
Say '### provisioned a second time'
$s = Get-Date
try { Add-AppxProvisionedPackage -Online -PackagePath "$d\Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.msixbundle" -LicensePath "$d\e53e159d00e04f729cc2180cffd1c02e_License1.xml" -DependencyPackagePath $deps -ErrorAction Stop | Out-Null; Say ("ok in {0:N0} s" -f ((Get-Date) - $s).TotalSeconds) } catch { Say "failed: $_" }
Say 'END'; New-Item C:\try\done | Out-Null
