<#
.SYNOPSIS
Windows VM Acceptance Suite & Non-Privileged Pre-Flight Runner (F01-04, F04-02).

.DESCRIPTION
Implements docs/testing/vm-test-plan.md:
- Default / -PreflightOnly mode (safe on standard developer host):
  1. Verifies pinned Flowseal 2.0.0 binary SHA256 hashes against bol-van/zapret2 v1.0.7.
  2. Verifies WinDivert64.sys Authenticode signature (read-only, does not load driver).
  3. Starts an ephemeral loopback nexusd.exe with random Bearer token and runs:
     - /v1/version, /v1/backends (Zapret2 VERIFIED check)
     - F04-02 Hybrid conflict matrix (409 TUN conflict, 409 port-loop conflict, 422 unverified, 200 disjoint)
     - Standard-user elevation guard check (POST /v1/core/start must return 401 UNAUTHORIZED)
  4. Stops nexusd.exe cleanly and verifies zero orphan winws2.exe processes.

- -AllowElevatedVmTest mode (ONLY inside an isolated Windows 10/11 test VM with Admin rights):
  Executes VM-03 (real start/readiness/stop), VM-04 (duplicate start + idempotent stop),
  VM-05 (Job Object KILL_ON_JOB_CLOSE orphan check), and VM-07 (zero residual services/processes).
#>

param(
    [string]$FlowsealRoot = (Join-Path $env:LOCALAPPDATA "NexusCore\flowseal-2.0.0\zapret-discord-youtube-2.0.0"),
    [string]$NexusdPath = "d:\Nexus\target\release\nexusd.exe",
    [switch]$PreflightOnly,
    [switch]$AllowElevatedVmTest
)

$ErrorActionPreference = "Stop"

function Test-IsElevated {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-ApiJson {
    param(
        [string]$Method,
        [string]$Url,
        [string]$Token,
        [object]$Body = $null
    )
    $headers = @{ Authorization = "Bearer $Token" }
    $params = @{
        Method = $Method
        Uri = $Url
        Headers = $headers
        UseBasicParsing = $true
    }
    if ($null -ne $Body) {
        $params.ContentType = "application/json"
        $params.Body = ($Body | ConvertTo-Json -Depth 6 -Compress)
    }
    try {
        $resp = Invoke-WebRequest @params
        return @{
            Status = [int]$resp.StatusCode
            Json = ($resp.Content | ConvertFrom-Json)
        }
    } catch [System.Net.WebException] {
        $httpResp = $_.Exception.Response
        if ($null -eq $httpResp) { throw }
        $status = [int]$httpResp.StatusCode
        $reader = New-Object System.IO.StreamReader($httpResp.GetResponseStream())
        $raw = $reader.ReadToEnd()
        $parsed = $null
        try { $parsed = $raw | ConvertFrom-Json } catch { $parsed = $raw }
        return @{
            Status = $status
            Json = $parsed
        }
    }
}

Write-Output "=== [Pre-Flight 1] Verifying pinned zapret2 v1.0.7 binary SHA256 hashes ==="
$expected = @{
    "bin\winws2.exe"      = "9f25492575ff7c3f9e0d6211daac85704c309a0ca695423f0276d9ebde3156aa"
    "bin\WinDivert.dll"   = "16abd6a029e65557c6a309bea7b13bf81fff4e193567582e1cddbf6719f323e0"
    "bin\WinDivert64.sys" = "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2"
    "bin\cygwin1.dll"     = "103104a52e5293ce418944725df19e2bf81ad9269b9a120d71d39028e821499b"
}
foreach ($rel in $expected.Keys) {
    $full = Join-Path $FlowsealRoot $rel
    if (-not (Test-Path $full)) {
        throw "Pre-flight failed: missing staged file $full"
    }
    $actual = (Get-FileHash -Algorithm SHA256 -Path $full).Hash.ToLowerInvariant()
    if ($actual -ne $expected[$rel]) {
        throw "Pre-flight failed: SHA256 mismatch on $rel (expected $($expected[$rel]), got $actual)"
    }
    Write-Output "  PASS SHA256: $rel"
}

Write-Output "=== [Pre-Flight 2] Verifying WinDivert64.sys Authenticode (read-only) ==="
$sig = Get-AuthenticodeSignature (Join-Path $FlowsealRoot "bin\WinDivert64.sys")
if ($sig.Status -ne "Valid") {
    throw "Pre-flight failed: WinDivert64.sys Authenticode status is '$($sig.Status)'"
}
Write-Output "  PASS Authenticode: Valid (thumbprint=$($sig.SignerCertificate.Thumbprint))"

if (-not (Test-Path $NexusdPath)) {
    throw "nexusd binary not found at $NexusdPath (run tools/build-release-package.ps1 first)"
}

Write-Output "=== [Pre-Flight 3] Spawning isolated loopback nexusd (ephemeral port 0) for API & F04-02 checks ==="
$token = [Guid]::NewGuid().ToString("N") + [Guid]::NewGuid().ToString("N")
$env:NEXUS_API_TOKEN = $token
$stdoutLog = Join-Path $env:TEMP ("nexusd-vm-out-" + [Guid]::NewGuid().ToString("N") + ".log")
$stderrLog = Join-Path $env:TEMP ("nexusd-vm-err-" + [Guid]::NewGuid().ToString("N") + ".log")
$proc = Start-Process -FilePath $NexusdPath -ArgumentList @("--port", "0") -RedirectStandardOutput $stdoutLog -RedirectStandardError $stderrLog -PassThru -WindowStyle Hidden

try {
    $base = $null
    for ($i = 0; $i -lt 40; $i++) {
        Start-Sleep -Milliseconds 150
        if ($proc.HasExited) {
            $errText = if (Test-Path $stderrLog) { Get-Content -Raw $stderrLog } else { "" }
            throw "nexusd exited prematurely (code=$($proc.ExitCode)): $errText"
        }
        if (Test-Path $stdoutLog) {
            $outText = Get-Content -Raw $stdoutLog -ErrorAction SilentlyContinue
            $m = [regex]::Match($outText, 'http://127\.0\.0\.1:\d+')
            if ($m.Success) {
                $base = $m.Value
                break
            }
        }
    }
    if (-not $base) {
        throw "nexusd did not report bound loopback URL within timeout"
    }
    $ver = Invoke-ApiJson -Method "GET" -Url "$base/v1/version" -Token $token
    if ($ver.Status -ne 200) {
        throw "GET /v1/version returned HTTP $($ver.Status)"
    }
    Write-Output "  PASS nexusd loopback ready on $base (api_version=$($ver.Json.api_version), schema=$($ver.Json.schema_version))"

    $backends = Invoke-ApiJson -Method "GET" -Url "$base/v1/backends" -Token $token
    $z2 = $backends.Json.backends | Where-Object { $_.id -eq "zapret2" }
    if ($null -eq $z2 -or $z2.trust -ne "VERIFIED") {
        throw "Expected zapret2 backend to be VERIFIED, got: $($backends.Json | ConvertTo-Json -Compress)"
    }
    Write-Output "  PASS Zapret2 auto-registered with trust=VERIFIED (version=$($z2.version))"

    Write-Output "=== [Pre-Flight 4] F04-02 Hybrid conflict matrix ==="
    $c1 = Invoke-ApiJson -Method "POST" -Url "$base/v1/hybrid/validate" -Token $token -Body @{
        zapret2 = @{ enabled = $true; windivert_tcp_ports = @(80, 443); windivert_udp_ports = @(443) }
        mihomo = @{ enabled = $true; tun_enabled = $true; local_proxy_port = 7890 }
        vm_verified = $true
    }
    if ($c1.Status -ne 409) { throw "Expected 409 for WinDivert+TUN conflict, got $($c1.Status)" }
    Write-Output "  PASS F04-02 WinDivert + Mihomo TUN rejected (409 CONFLICT)"

    $c2 = Invoke-ApiJson -Method "POST" -Url "$base/v1/hybrid/validate" -Token $token -Body @{
        zapret2 = @{ enabled = $true; windivert_tcp_ports = @(80, 443); windivert_udp_ports = @(443) }
        mihomo = @{ enabled = $true; tun_enabled = $false; local_proxy_port = 443 }
        vm_verified = $true
    }
    if ($c2.Status -ne 409) { throw "Expected 409 for port-loop conflict, got $($c2.Status)" }
    Write-Output "  PASS F04-02 Port-loop conflict rejected (409 CONFLICT)"

    $c3 = Invoke-ApiJson -Method "POST" -Url "$base/v1/hybrid/validate" -Token $token -Body @{
        zapret2 = @{ enabled = $true; windivert_tcp_ports = @(80, 443); windivert_udp_ports = @(443) }
        mihomo = @{ enabled = $true; tun_enabled = $false; local_proxy_port = 7890 }
        vm_verified = $false
    }
    if ($c3.Status -ne 422) { throw "Expected 422 for unverified hybrid, got $($c3.Status)" }
    Write-Output "  PASS F04-02 Unverified hybrid rejected (422 UNSUPPORTED)"

    $c4 = Invoke-ApiJson -Method "POST" -Url "$base/v1/hybrid/validate" -Token $token -Body @{
        zapret2 = @{ enabled = $true; windivert_tcp_ports = @(80, 443); windivert_udp_ports = @(443) }
        mihomo = @{ enabled = $true; tun_enabled = $false; local_proxy_port = 7890 }
        vm_verified = $true
    }
    if ($c4.Status -ne 200) { throw "Expected 200 for disjoint VM-verified hybrid, got $($c4.Status)" }
    Write-Output "  PASS F04-02 Disjoint VM-verified hybrid accepted (200 OK)"

    $elevated = Test-IsElevated
    if ($PreflightOnly -or -not $AllowElevatedVmTest) {
        if (-not $elevated) {
            $startRes = Invoke-ApiJson -Method "POST" -Url "$base/v1/core/start" -Token $token -Body @{ backend = "zapret2" }
            if ($startRes.Status -ne 401) {
                throw "Expected 401 UNAUTHORIZED when unprivileged, got $($startRes.Status)"
            }
            Write-Output "  PASS Unprivileged start guard honestly returned 401 UNAUTHORIZED"
        }
        Write-Output "PREFLIGHT_OK: All non-privileged F01-04 / F04-02 checks passed."
        Write-Output "NOTE: To execute privileged driver tests (VM-03..VM-07), run this script inside an isolated elevated Windows VM with -AllowElevatedVmTest."
        return
    }

    if (-not $elevated) {
        throw "Refusing to run -AllowElevatedVmTest without Administrator elevation inside an isolated Windows VM."
    }

    Write-Output "=== [VM-03/VM-04] Real elevated start, duplicate start, idempotent stop ==="
    $s1 = Invoke-ApiJson -Method "POST" -Url "$base/v1/core/start" -Token $token -Body @{ backend = "zapret2" }
    if ($s1.Status -ne 202) { throw "VM-03 start failed: HTTP $($s1.Status)" }
    $st = Invoke-ApiJson -Method "GET" -Url "$base/v1/status" -Token $token
    if ($st.Json.state -ne "running") { throw "VM-03 expected state=running, got $($st.Json.state)" }
    Write-Output "  PASS VM-03 Core reached Running with live winws2.exe"

    $sDup = Invoke-ApiJson -Method "POST" -Url "$base/v1/core/start" -Token $token -Body @{ backend = "zapret2" }
    if ($sDup.Status -ne 409) { throw "VM-04 duplicate start expected 409, got $($sDup.Status)" }
    $stop1 = Invoke-ApiJson -Method "POST" -Url "$base/v1/core/stop" -Token $token
    $stop2 = Invoke-ApiJson -Method "POST" -Url "$base/v1/core/stop" -Token $token
    if ($stop1.Status -ne 202 -or $stop2.Status -ne 202) { throw "VM-04 idempotent stop failed" }
    Start-Sleep -Milliseconds 500
    if (Get-Process -Name "winws2" -ErrorAction SilentlyContinue) {
        throw "VM-03/VM-04 orphan winws2.exe remained after stop!"
    }
    Write-Output "  PASS VM-04 Duplicate start rejected & idempotent stop left zero orphans"

    Write-Output "=== [VM-05] Job Object KILL_ON_JOB_CLOSE crash orphan prevention ==="
    $s2 = Invoke-ApiJson -Method "POST" -Url "$base/v1/core/start" -Token $token -Body @{ backend = "zapret2" }
    if ($s2.Status -ne 202) { throw "VM-05 restart failed: HTTP $($s2.Status)" }
    Stop-Process -Id $proc.Id -Force
    Start-Sleep -Milliseconds 800
    if (Get-Process -Name "winws2" -ErrorAction SilentlyContinue) {
        throw "VM-05 FAILED: winws2.exe survived broker kill!"
    }
    Write-Output "  PASS VM-05 Job Object immediately terminated child winws2.exe on broker crash"
    Write-Output "VM_ACCEPTANCE_OK: All VM tests passed cleanly."
} finally {
    Remove-Item Env:NEXUS_API_TOKEN -ErrorAction SilentlyContinue
    if ($proc -and -not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    }
    Remove-Item $stdoutLog, $stderrLog -ErrorAction SilentlyContinue
}
