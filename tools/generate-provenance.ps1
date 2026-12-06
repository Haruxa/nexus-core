# Release, Packaging & Uninstall Verification Script (REL-01, Non-Privileged Local Provenance)
# Generates deterministic SHA256 checksums for built Nexus artifacts without modifying OS state.

param(
    [string]$OutDir = "target/release-provenance"
)

$ErrorActionPreference = "Stop"

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$artifacts = @(
    "Cargo.lock",
    "apps/desktop/package-lock.json",
    "THIRD_PARTY_NOTICES.md",
    "third_party/source-manifest.md"
)

$checksumLines = @()
foreach ($rel in $artifacts) {
    if (Test-Path $rel) {
        $hash = (Get-FileHash -Algorithm SHA256 -Path $rel).Hash.ToLowerInvariant()
        $checksumLines += "$hash  $rel"
    }
}

$outFile = Join-Path $OutDir "SHA256SUMS.txt"
$checksumLines | Set-Content -Encoding UTF8 $outFile
Write-Output "Wrote $($checksumLines.Count) provenance entries to $outFile"
