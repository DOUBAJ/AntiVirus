# Downloads the official ClamAV for Windows (x64) from Cisco Talos' GitHub releases (HTTPS),
# checks the archive against a pinned SHA-256 and copies the engine into engines/clamav.
# Note: the ClamAV Windows executables are not Authenticode-signed by Cisco, so the pinned
# hash is the integrity check (same file as the Chocolatey "clamav" package, whose checksum matched). Signature databases are NOT bundled: freshclam downloads
# them on first launch (they change several times a day).
param([string]$Version = "1.5.5",
      [string]$Sha256 = "90169F5E551010BFBD0208B50D9B2FA8988EF396CCCBD46B0CC8CAE03E22A4A4")
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$url = "https://github.com/Cisco-Talos/clamav/releases/download/clamav-$Version/clamav-$Version.win.x64.zip"
$tmp = Join-Path $env:TEMP "clamav-$Version"
Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
New-Item -ItemType Directory $tmp | Out-Null
Write-Host "Téléchargement $url"
Invoke-WebRequest -Uri $url -OutFile "$tmp\clamav.zip" -UseBasicParsing
$hash = (Get-FileHash "$tmp\clamav.zip" -Algorithm SHA256).Hash
Write-Host "SHA-256: $hash"
if ($hash -ne $Sha256.ToUpper()) { throw "Empreinte SHA-256 inattendue : archive refusée" }
Expand-Archive "$tmp\clamav.zip" -DestinationPath "$tmp\x"
$src = (Get-ChildItem "$tmp\x" -Recurse -Filter clamscan.exe | Select-Object -First 1).DirectoryName
foreach ($exe in "clamscan.exe", "clamd.exe", "freshclam.exe") {
    if (-not (Test-Path (Join-Path $src $exe))) { throw "$exe manquant" }
    $sig = Get-AuthenticodeSignature (Join-Path $src $exe)
    Write-Host "$exe : signature Authenticode = $($sig.Status)"
}
$dst = Join-Path $root "engines\clamav"
Get-ChildItem $dst -Exclude README.md -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force
Copy-Item "$src\*" $dst -Recurse -Exclude *.pdb, *.conf.sample
Copy-Item "$src\*.conf.sample" $dst -ErrorAction SilentlyContinue
# not needed at runtime: developer libraries, headers, manual (keeps the package smaller)
Get-ChildItem $dst -Recurse -Include *.lib, *.pdb | Remove-Item -Force
foreach ($d in "UserManual", "include") { Remove-Item (Join-Path $dst $d) -Recurse -Force -ErrorAction SilentlyContinue }
Write-Host "ClamAV $Version copié dans $dst"
