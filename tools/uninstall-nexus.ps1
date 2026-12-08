<#
.SYNOPSIS
Clean uninstaller for Nexus Core local user data (REL-01).

.DESCRIPTION
Removes ONLY Nexus Core-owned local data directory (SQLite database, snapshots, staged Flowseal cache).
Never modifies Windows Firewall, Windows Defender, OS DNS settings, system services, or unrelated user files.
Supports -DryRun and custom -DataDir for isolated sandbox verification.
#>

param(
    [string]$DataDir = (Join-Path $env:LOCALAPPDATA "NexusCore"),
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

$resolvedTarget = [System.IO.Path]::GetFullPath($DataDir)

# Safety guard: refuse to delete drive roots or parent user profile directories.
$forbidden = @(
    [System.IO.Path]::GetFullPath($env:USERPROFILE),
    [System.IO.Path]::GetFullPath($env:LOCALAPPDATA),
    [System.IO.Path]::GetPathRoot($resolvedTarget)
)
if ($forbidden -contains $resolvedTarget) {
    throw "Safety refusal: refusing to remove protected path '$resolvedTarget'"
}

$running = Get-Process -Name "Nexus", "NexusCore", "nexusd" -ErrorAction SilentlyContinue
if ($running -and -not $DryRun) {
    throw "Nexus or NexusCore is still running (PID(s): $($running.Id -join ', ')). Close the application before uninstalling."
}

if (-not (Test-Path $resolvedTarget)) {
    Write-Output "CLEAN: Nexus data directory does not exist ($resolvedTarget). Zero residual files."
    exit 0
}

if ($DryRun) {
    $items = Get-ChildItem -Path $resolvedTarget -Recurse -Force -ErrorAction SilentlyContinue
    Write-Output "DRY-RUN: Would remove '$resolvedTarget' ($($items.Count) items)."
    exit 0
}

Remove-Item -Path $resolvedTarget -Recurse -Force
if (Test-Path $resolvedTarget) {
    throw "Residual directory still exists after uninstall: $resolvedTarget"
}

Write-Output "UNINSTALL_OK: Removed '$resolvedTarget' with zero residual Nexus-owned files and zero OS setting changes."
