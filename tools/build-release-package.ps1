<#
.SYNOPSIS
Builds the portable Windows x64 release package, CycloneDX SBOM, and SHA256SUMS provenance (REL-01).

.DESCRIPTION
Strictly enforces third-party license/redistribution boundaries:
- Bundles ONLY Nexus Core own binaries (NexusCore.exe, nexusd.exe, nexus.exe), WebView2Loader.dll,
  LICENSE, THIRD_PARTY_NOTICES.md, USER_GUIDE.md, config/example.yaml, and uninstall-nexus.ps1.
- Refuses to proceed if any forbidden third-party binary (cygwin1.dll, WinDivert64.sys, WinDivert.dll,
  winws2.exe) is found inside the staging tree.
- Generates deterministic SHA256SUMS.txt and CycloneDX 1.5 sbom.cdx.json from Cargo.lock & package-lock.json.
#>

param(
    [string]$Version = "0.1.0-alpha.1",
    [string]$OutRoot = "d:\Nexus\dist\release",
    [switch]$RebuildDesktop
)

$ErrorActionPreference = "Stop"

$repoRoot = "d:\Nexus"
Set-Location $repoRoot

Write-Output "[1/5] Building release CLI & daemon binaries (nexusd.exe, nexus.exe)..."
cargo build --release --locked -p nexus-api --bin nexusd -p nexus-cli --bin nexus
if ($LASTEXITCODE -ne 0) {
    throw "cargo release build failed with exit code $LASTEXITCODE"
}

if ($RebuildDesktop -or -not (Test-Path "d:\Nexus\dist\NexusCore.exe")) {
    Write-Output "[1b/5] Building Tauri desktop release binary..."
    Push-Location "d:\Nexus\apps\desktop"
    try {
        npm run tauri -- build --no-bundle
        if ($LASTEXITCODE -ne 0) {
            throw "tauri build failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }
    Copy-Item "d:\Nexus\apps\desktop\src-tauri\target\release\nexus-desktop-host.exe" "d:\Nexus\dist\NexusCore.exe" -Force
}

$pkgName = "NexusCore-$Version-windows-x64"
$stageDir = Join-Path $env:TEMP ("nexus-stage-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $OutRoot | Out-Null
New-Item -ItemType Directory -Force -Path $stageDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $stageDir "config") | Out-Null

Write-Output "[2/5] Staging clean release artifacts into $stageDir..."
$copies = @(
    @{ Src = "d:\Nexus\dist\NexusCore.exe"; Dst = "NexusCore.exe" },
    @{ Src = "d:\Nexus\dist\WebView2Loader.dll"; Dst = "WebView2Loader.dll" },
    @{ Src = "d:\Nexus\target\release\nexusd.exe"; Dst = "nexusd.exe" },
    @{ Src = "d:\Nexus\target\release\nexus.exe"; Dst = "nexus.exe" },
    @{ Src = "d:\Nexus\LICENSE"; Dst = "LICENSE" },
    @{ Src = "d:\Nexus\THIRD_PARTY_NOTICES.md"; Dst = "THIRD_PARTY_NOTICES.md" },
    @{ Src = "d:\Nexus\USER_GUIDE.md"; Dst = "USER_GUIDE.md" },
    @{ Src = "d:\Nexus\config\example.yaml"; Dst = "config\example.yaml" },
    @{ Src = "d:\Nexus\tools\uninstall-nexus.ps1"; Dst = "uninstall-nexus.ps1" }
)

foreach ($item in $copies) {
    if (-not (Test-Path $item.Src)) {
        throw "Required release artifact missing: $($item.Src)"
    }
    Copy-Item -Path $item.Src -Destination (Join-Path $stageDir $item.Dst) -Force
}

# Hard compliance gate: verify ZERO forbidden third-party drivers/Cygwin/winws2 binaries are bundled.
$forbiddenNames = @("cygwin1.dll", "WinDivert64.sys", "WinDivert.dll", "winws2.exe", "mihomo.exe")
$foundForbidden = Get-ChildItem -Path $stageDir -Recurse -File | Where-Object { $forbiddenNames -contains $_.Name }
if ($foundForbidden) {
    throw "COMPLIANCE VIOLATION: forbidden third-party binary found in release stage: $($foundForbidden.FullName -join ', ')"
}

Write-Output "[3/5] Generating CycloneDX 1.5 SBOM (sbom.cdx.json)..."
$components = New-Object System.Collections.Generic.List[object]

# Parse Cargo.lock packages
$cargoLockText = Get-Content -Raw -Path (Join-Path $repoRoot "Cargo.lock")
$cargoBlocks = $cargoLockText -split '\[\[package\]\]'
foreach ($blk in $cargoBlocks | Select-Object -Skip 1) {
    $nameMatch = [regex]::Match($blk, '(?m)^name = "([^"]+)"')
    $verMatch = [regex]::Match($blk, '(?m)^version = "([^"]+)"')
    if ($nameMatch.Success -and $verMatch.Success) {
        $components.Add(@{
            type = "library"
            name = $nameMatch.Groups[1].Value
            version = $verMatch.Groups[1].Value
            purl = "pkg:cargo/$($nameMatch.Groups[1].Value)@$($verMatch.Groups[1].Value)"
        })
    }
}

# Parse apps/desktop/package-lock.json packages (JavaScriptSerializer handles "" root key on PowerShell 5.1)
$npmLockPath = Join-Path $repoRoot "apps\desktop\package-lock.json"
if (Test-Path $npmLockPath) {
    Add-Type -AssemblyName System.Web.Extensions
    $serializer = New-Object System.Web.Script.Serialization.JavaScriptSerializer
    $serializer.MaxJsonLength = 67108864
    $npmLock = $serializer.DeserializeObject((Get-Content -Raw -Path $npmLockPath))
    if ($npmLock.ContainsKey("packages")) {
        foreach ($key in $npmLock["packages"].Keys) {
            if ([string]::IsNullOrWhiteSpace($key)) { continue }
            $pkg = $npmLock["packages"][$key]
            if ($pkg -is [System.Collections.IDictionary] -and $pkg.ContainsKey("version")) {
                $cleanName = $key -replace '^node_modules/', ''
                $components.Add(@{
                    type = "library"
                    name = $cleanName
                    version = [string]$pkg["version"]
                    purl = "pkg:npm/$cleanName@$($pkg['version'])"
                })
            }
        }
    }
}

$sbom = [ordered]@{
    bomFormat = "CycloneDX"
    specVersion = "1.5"
    version = 1
    metadata = [ordered]@{
        timestamp = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        component = [ordered]@{
            type = "application"
            name = "nexus-core"
            version = $Version
            licenses = @(@{ license = @{ id = "GPL-3.0-only" } })
        }
    }
    components = $components
}

$sbomPath = Join-Path $stageDir "sbom.cdx.json"
$sbom | ConvertTo-Json -Depth 6 | Set-Content -Encoding UTF8 -Path $sbomPath

Write-Output "[4/5] Generating SHA256SUMS.txt..."
$stageFiles = Get-ChildItem -Path $stageDir -Recurse -File | Sort-Object FullName
$sumLines = @()
foreach ($f in $stageFiles) {
    $rel = $f.FullName.Substring($stageDir.Length + 1).Replace('\', '/')
    $hash = (Get-FileHash -Algorithm SHA256 -Path $f.FullName).Hash.ToLowerInvariant()
    $sumLines += "$hash  $rel"
}
$sumPath = Join-Path $stageDir "SHA256SUMS.txt"
$sumLines | Set-Content -Encoding UTF8 -Path $sumPath

Write-Output "[5/5] Creating portable ZIP archive..."
$zipPath = Join-Path $OutRoot "$pkgName.zip"
if (Test-Path $zipPath) {
    Remove-Item -Path $zipPath -Force
}
Compress-Archive -Path (Join-Path $stageDir "*") -DestinationPath $zipPath -CompressionLevel Optimal
$zipHash = (Get-FileHash -Algorithm SHA256 -Path $zipPath).Hash.ToLowerInvariant()
"$zipHash  $pkgName.zip" | Set-Content -Encoding UTF8 -Path "$zipPath.sha256"
Remove-Item -Path $stageDir -Recurse -Force -ErrorAction SilentlyContinue

Write-Output "RELEASE_PACKAGE_OK:"
Write-Output "  Archive : $zipPath"
Write-Output "  SHA256  : $zipHash"
Write-Output "  SBOM    : $($components.Count) components recorded in sbom.cdx.json"
Write-Output "  Note    : Release artifacts are unsigned (code signing requires owner EV/OV certificate)."
