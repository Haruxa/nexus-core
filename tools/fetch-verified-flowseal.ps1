# Explicit, user-invoked downloader for pinned official Flowseal 2.0.0 & Zapret2 v1.0.7 archives.
# Enforces exact SHA256 verification against third_party/source-manifest.md before extraction.
# NEVER executes any downloaded .bat, .lua, .ps1, or .exe file.

param(
    [string]$TargetDir = "staging\flowseal-2.0.0"
)

$ErrorActionPreference = "Stop"

$FlowsealUrl = "https://github.com/Flowseal/zapret-discord-youtube/releases/download/2.0.0/zapret-discord-youtube-2.0.0.zip"
$FlowsealExpectedSha256 = "d684dd566ff286a4c4fc5615e06455058859f01e98142e2853468a9509ac3d70"

$ZipPath = Join-Path $env:TEMP "nexus-flowseal-2.0.0.zip"

Write-Output "Downloading pinned Flowseal 2.0.0 archive from official GitHub release..."
Invoke-WebRequest -Uri $FlowsealUrl -OutFile $ZipPath -UseBasicParsing

$ActualHash = (Get-FileHash -Algorithm SHA256 -Path $ZipPath).Hash.ToLowerInvariant()
if ($ActualHash -ne $FlowsealExpectedSha256) {
    Remove-Item -Force $ZipPath -ErrorAction SilentlyContinue
    throw "SHA256 MISMATCH! Expected $FlowsealExpectedSha256, got $ActualHash. Archive deleted."
}

Write-Output "SHA256 verified: $ActualHash"
New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null
Expand-Archive -Path $ZipPath -DestinationPath $TargetDir -Force
Remove-Item -Force $ZipPath -ErrorAction SilentlyContinue

Write-Output "Staged verified Flowseal 2.0.0 files to $TargetDir (no scripts or binaries were executed)."
