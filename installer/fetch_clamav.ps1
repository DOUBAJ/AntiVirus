# Downloads the official ClamAV for Windows (x64) from Cisco Talos' GitHub releases,
# checks the Authenticode signature of the executables (signed by Cisco) and copies the
# engine into engines/clamav. Signature databases are NOT bundled: freshclam downloads
# them on first launch (they change several times a day).
param([string]$Version = "1.5.5")
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$url = "https://github.com/Cisco-Talos/clamav/releases/download/clamav-$Version/clamav-$Version.win.x64.zip"
$tmp = Join-Path $env:TEMP "clamav-$Version"
Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
New-Item -ItemType Directory $tmp | Out-Null
Write-Host "Téléchargement $url"
Invoke-WebRequest -Uri $url -OutFile "$tmp\clamav.zip" -UseBasicParsing
Write-Host ("SHA-256: " + (Get-FileHash "$tmp\clamav.zip" -Algorithm SHA256).Hash)
Expand-Archive "$tmp\clamav.zip" -DestinationPath "$tmp\x"
$src = (Get-ChildItem "$tmp\x" -Recurse -Filter clamscan.exe | Select-Object -First 1).DirectoryName
foreach ($exe in "clamscan.exe", "clamd.exe", "freshclam.exe") {
    $sig = Get-AuthenticodeSignature (Join-Path $src $exe)
    if ($sig.Status -ne "Valid" -or $sig.SignerCertificate.Subject -notmatch "Cisco") {
        throw "Signature invalide pour $exe : $($sig.Status) $($sig.SignerCertificate.Subject)"
    }
    Write-Host "$exe signé par: $($sig.SignerCertificate.Subject)"
}
$dst = Join-Path $root "engines\clamav"
Get-ChildItem $dst -Exclude README.md -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force
Copy-Item "$src\*" $dst -Recurse -Exclude *.pdb, *.conf.sample
Copy-Item "$src\*.conf.sample" $dst -ErrorAction SilentlyContinue
Write-Host "ClamAV $Version copié dans $dst"
