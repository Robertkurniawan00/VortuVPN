param(
    [switch]$IncludeLinuxServer = $true,
    [switch]$CreateZip = $true,
    [switch]$SkipTests = $false,
    [switch]$RestartService = $false,
    [string]$SignThumbprint = "",
    [string]$CertPfxPath = "",
    [string]$CertPassword = "",
    [string]$TimestampUrl = "http://timestamp.digicert.com"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path

$ExpectedWintunSha256 = "E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE"
$ExpectedOpenVpnSha256 = "89479084F420CA55864C957A689971C327209D9C0E7EA4302DF947E7CEFFF8C2"

# Ensure user-local toolchains are on PATH if installed via .toolchains
$GoBin = Join-Path $env:USERPROFILE ".toolchains\go\bin"
$DotnetBin = Join-Path $env:USERPROFILE ".toolchains\dotnet"
$ZigBin = Join-Path $env:USERPROFILE ".toolchains\zig"
if (Test-Path $GoBin) { $env:PATH = "$GoBin;$env:PATH" }
if (Test-Path $DotnetBin) { $env:PATH = "$DotnetBin;$env:PATH" }
if (Test-Path $ZigBin) { $env:PATH = "$ZigBin;$env:PATH" }

$DistWin = Join-Path $Root "dist\VortuVPN"
$StageWin = Join-Path $Root "dist\.staging\VortuVPN"
$NextWin = Join-Path $Root "dist\VortuVPN-next"
$DistWinServer = Join-Path $Root "dist\server-win-x64"
$DistLinux = Join-Path $Root "dist\linux-amd64"
$WintunDir = Join-Path $Root ".tools\wintun\bin\amd64"
$WintunSrc = Join-Path $WintunDir "wintun.dll"

function Test-IsElevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-DirFilesLocked([string]$DirPath) {
    if (-not (Test-Path $DirPath)) { return @() }
    $locked = @()
    foreach ($name in @("VortuVPN.Wfp.dll", "vortuvpn-core.exe", "VortuVPN.exe", "wintun.dll")) {
        $p = Join-Path $DirPath $name
        if (-not (Test-Path $p)) { continue }
        try {
            $fs = [System.IO.File]::Open($p, 'Open', 'ReadWrite', 'None')
            $fs.Close()
        } catch {
            $locked += $name
        }
    }
    return $locked
}

# Build into clean staging directory so a running VortuVPNCore service never breaks or gets half-overwritten.
if (Test-Path $StageWin) { Remove-Item -Recurse -Force $StageWin }
New-Item -ItemType Directory -Force -Path $StageWin | Out-Null
New-Item -ItemType Directory -Force -Path $DistWin | Out-Null
New-Item -ItemType Directory -Force -Path $DistWinServer | Out-Null
New-Item -ItemType Directory -Force -Path $DistLinux | Out-Null

Write-Host "[1/5] Compiling native C WFP Kill-Switch & App Guard (VortuVPN.Wfp.dll)..." -ForegroundColor Cyan
$WfpSrc = Join-Path $Root "native\VortuVPN.Wfp\wfp_killswitch.c"
$WfpRc  = Join-Path $Root "native\VortuVPN.Wfp\version.rc"
$WfpRes = Join-Path $env:TEMP "vortuvpn-wfp-version.res"
$WfpOut = Join-Path $StageWin "VortuVPN.Wfp.dll"
$WfpInputs = @($WfpSrc)
$WinSdkRc = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Filter "rc.exe" -Recurse -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -match "\\x64\\" } |
    Sort-Object FullName -Descending |
    Select-Object -First 1 -ExpandProperty FullName
if ($WinSdkRc -and (Test-Path $WfpRc)) {
    & $WinSdkRc /nologo /fo $WfpRes $WfpRc
    if ($LASTEXITCODE -eq 0 -and (Test-Path $WfpRes)) { $WfpInputs += $WfpRes }
}
zig cc -target x86_64-windows-gnu -shared -O2 -Wall -Wextra @WfpInputs -lfwpuclnt -o $WfpOut
if ($LASTEXITCODE -ne 0) { throw "VortuVPN.Wfp.dll compilation failed with exit code $LASTEXITCODE" }
Remove-Item -Force $WfpRes -ErrorAction SilentlyContinue
Remove-Item -Force (Join-Path $StageWin "*.lib") -ErrorAction SilentlyContinue
Remove-Item -Force (Join-Path $StageWin "*.exp") -ErrorAction SilentlyContinue

Write-Host "[2/5] Ensuring & verifying Wintun Layer-3 driver (wintun.dll)..." -ForegroundColor Cyan
if (-not (Test-Path $WintunSrc)) {
    New-Item -ItemType Directory -Force -Path $WintunDir | Out-Null
    $WintunZip = Join-Path $env:TEMP "wintun-0.14.1.zip"
    Invoke-WebRequest -Uri "https://www.wintun.net/builds/wintun-0.14.1.zip" -OutFile $WintunZip
    $ExtractTmp = Join-Path $env:TEMP "wintun-extract"
    if (Test-Path $ExtractTmp) { Remove-Item -Recurse -Force $ExtractTmp }
    Expand-Archive -Path $WintunZip -DestinationPath $ExtractTmp -Force
    Copy-Item (Join-Path $ExtractTmp "wintun\bin\amd64\wintun.dll") $WintunSrc -Force
    Remove-Item -Recurse -Force $ExtractTmp -ErrorAction SilentlyContinue
    Remove-Item -Force $WintunZip -ErrorAction SilentlyContinue
}
$ActualWintunHash = (Get-FileHash $WintunSrc -Algorithm SHA256).Hash
if ($ActualWintunHash -ne $ExpectedWintunSha256) {
    throw "wintun.dll SHA-256 mismatch! Expected $ExpectedWintunSha256, got $ActualWintunHash"
}
Copy-Item $WintunSrc (Join-Path $StageWin "wintun.dll") -Force

Write-Host "[2b/5] Staging & verifying portable OpenVPN 2.6 runtime + Wintun support..." -ForegroundColor Cyan
$OvpnMsiDir = Join-Path $Root ".tools\openvpn_msi"
$OvpnBinSrc = Join-Path $OvpnMsiDir "OpenVPN\bin"
if (-not (Test-Path (Join-Path $OvpnBinSrc "openvpn.exe"))) {
    New-Item -ItemType Directory -Force -Path $OvpnMsiDir | Out-Null
    $OvpnMsi = Join-Path $env:TEMP "openvpn-2.6.14.msi"
    Invoke-WebRequest -Uri "https://swupdate.openvpn.net/community/releases/OpenVPN-2.6.14-I001-amd64.msi" -OutFile $OvpnMsi -UseBasicParsing
    $msiProc = Start-Process -FilePath "msiexec.exe" -ArgumentList "/a `"$OvpnMsi`" /qn TARGETDIR=`"$OvpnMsiDir`"" -Wait -PassThru
    Remove-Item -Force $OvpnMsi -ErrorAction SilentlyContinue
    if ($msiProc.ExitCode -ne 0 -or -not (Test-Path (Join-Path $OvpnBinSrc "openvpn.exe"))) {
        throw "OpenVPN MSI extraction failed (exit code $($msiProc.ExitCode))."
    }
}
$ActualOvpnHash = (Get-FileHash (Join-Path $OvpnBinSrc "openvpn.exe") -Algorithm SHA256).Hash
if ($ActualOvpnHash -ne $ExpectedOpenVpnSha256) {
    throw "openvpn.exe SHA-256 mismatch! Expected $ExpectedOpenVpnSha256, got $ActualOvpnHash"
}
$OvpnStage = Join-Path $StageWin "openvpn"
$OvpnSslStage = Join-Path $OvpnStage "ssl\modules"
New-Item -ItemType Directory -Force -Path $OvpnStage | Out-Null
New-Item -ItemType Directory -Force -Path $OvpnSslStage | Out-Null
foreach ($f in @("openvpn.exe", "libcrypto-3-x64.dll", "libssl-3-x64.dll", "libpkcs11-helper-1.dll", "vcruntime140.dll")) {
    $srcFile = Join-Path $OvpnBinSrc $f
    if (-not (Test-Path $srcFile)) { throw "Required OpenVPN runtime binary missing: $srcFile" }
    Copy-Item $srcFile (Join-Path $OvpnStage $f) -Force
}
$LegacySrc = Join-Path $OvpnMsiDir "OpenVPN\ssl\modules\legacy.dll"
if (Test-Path $LegacySrc) { Copy-Item $LegacySrc (Join-Path $OvpnSslStage "legacy.dll") -Force }
Copy-Item $WintunSrc (Join-Path $OvpnStage "wintun.dll") -Force

Write-Host "[3/5] Testing & building Go Wintun client core & self-hosted server..." -ForegroundColor Cyan
Push-Location (Join-Path $Root "engine")
try {
    $env:GOOS = "windows"
    $env:GOARCH = "amd64"
    $env:CGO_ENABLED = "0"
    if (-not $SkipTests) {
        Write-Host "  Running Go unit tests..." -ForegroundColor DarkCyan
        go test ./...
        if ($LASTEXITCODE -ne 0) { throw "go test failed with exit code $LASTEXITCODE" }
    }
    go build -ldflags="-s -w" -o (Join-Path $StageWin "vortuvpn-core.exe") ./cmd/vortuvpn-core
    if ($LASTEXITCODE -ne 0) { throw "vortuvpn-core build failed with exit code $LASTEXITCODE" }

    go build -ldflags="-s -w" -o (Join-Path $DistWinServer "vortuvpn-server.exe") ./cmd/vortuvpn-server
    if ($LASTEXITCODE -ne 0) { throw "vortuvpn-server (windows) build failed with exit code $LASTEXITCODE" }

    if ($IncludeLinuxServer) {
        $env:GOOS = "linux"
        $env:GOARCH = "amd64"
        go build -ldflags="-s -w" -o (Join-Path $DistLinux "vortuvpn-server") ./cmd/vortuvpn-server
        if ($LASTEXITCODE -ne 0) { throw "vortuvpn-server (linux) build failed with exit code $LASTEXITCODE" }
    }
}
finally {
    Remove-Item Env:GOOS -ErrorAction SilentlyContinue
    Remove-Item Env:GOARCH -ErrorAction SilentlyContinue
    Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue
    Pop-Location
}

Write-Host "[4/5] Testing & publishing self-contained C# .NET 8 WPF App (VortuVPN.exe)..." -ForegroundColor Cyan
Push-Location (Join-Path $Root "src")
try {
    if (-not $SkipTests) {
        Write-Host "  Running C# Core tests..." -ForegroundColor DarkCyan
        dotnet run --project .\VortuVPN.Core.Tests\VortuVPN.Core.Tests.csproj -c Release
        if ($LASTEXITCODE -ne 0) { throw "C# Core tests failed with exit code $LASTEXITCODE" }
    }
    dotnet publish .\VortuVPN.App\VortuVPN.App.csproj -c Release -r win-x64 --self-contained true -o $StageWin
    if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed with exit code $LASTEXITCODE" }
}
finally {
    Pop-Location
}

$ShortcutIconSrc = Join-Path $Root "src\VortuVPN.App\Resources\vortuvpn-shortcut.ico"
if (Test-Path $ShortcutIconSrc) {
    Copy-Item $ShortcutIconSrc (Join-Path $StageWin "vortuvpn-shortcut.ico") -Force
}

Get-ChildItem -Path $StageWin -Include *.pdb,*.lib,*.exp -Recurse -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue

if ($SignThumbprint -ne "" -or $CertPfxPath -ne "") {
    Write-Host "[4b/5] Authenticode signing staged VortuVPN binaries..." -ForegroundColor Cyan
    $signtool = Get-ChildItem -Path "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Filter "signtool.exe" -Recurse -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match "\\x64\\" } |
        Sort-Object FullName -Descending |
        Select-Object -First 1 -ExpandProperty FullName
    if (-not $signtool) { throw "signtool.exe not found in Windows Kits 10 SDK." }

    $signTargets = @(
        (Join-Path $StageWin "VortuVPN.Wfp.dll"),
        (Join-Path $StageWin "vortuvpn-core.exe"),
        (Join-Path $DistWinServer "vortuvpn-server.exe"),
        (Join-Path $StageWin "VortuVPN.Core.dll"),
        (Join-Path $StageWin "VortuVPN.dll"),
        (Join-Path $StageWin "VortuVPN.exe")
    ) | Where-Object { Test-Path $_ }

    foreach ($target in $signTargets) {
        if ($CertPfxPath -ne "") {
            $signArgs = @("sign", "/fd", "SHA256", "/f", $CertPfxPath, "/tr", $TimestampUrl, "/td", "SHA256")
            if ($CertPassword -ne "") { $signArgs += @("/p", $CertPassword) }
            $signArgs += $target
            & $signtool @signArgs
        } else {
            & $signtool sign /fd SHA256 /sha1 $SignThumbprint /tr $TimestampUrl /td SHA256 $target
        }
        if ($LASTEXITCODE -ne 0) { throw "signtool failed for $target with exit code $LASTEXITCODE" }
    }
}

# Package ZIP archives directly from clean staging directory (never affected by locked live service files).
if ($CreateZip) {
    Write-Host "[5/5] Packaging portable archives (Desktop + Browser Extension)..." -ForegroundColor Cyan
    $ZipOut = Join-Path $Root "dist\VortuVPN-win-x64.zip"
    if (Test-Path $ZipOut) { Remove-Item -Force $ZipOut }
    Compress-Archive -Path (Join-Path $StageWin "*") -DestinationPath $ZipOut -CompressionLevel Optimal

    $ExtDir = Join-Path $Root "extension"
    $ExtZip = Join-Path $Root "dist\VortuVPN-Extension.zip"
    if (Test-Path $ExtDir) {
        $ExtStage = Join-Path $Root "dist\.staging\extension"
        if (Test-Path $ExtStage) { Remove-Item -Recurse -Force $ExtStage }
        Copy-Item -Recurse -Force $ExtDir $ExtStage
        $MetaDir = Join-Path $ExtStage "_metadata"
        if (Test-Path $MetaDir) { Remove-Item -Recurse -Force $MetaDir -ErrorAction SilentlyContinue }
        if (Test-Path $ExtZip) { Remove-Item -Force $ExtZip }
        Compress-Archive -Path (Join-Path $ExtStage "*") -DestinationPath $ExtZip -CompressionLevel Optimal
        Remove-Item -Recurse -Force $ExtStage -ErrorAction SilentlyContinue
    }
}

# Deploy staging directory into dist\VortuVPN safely (handling locked files from running VortuVPNCore service).
$lockedFiles = Test-DirFilesLocked $DistWin
$svc = Get-Service VortuVPNCore -ErrorAction SilentlyContinue
$wasRunning = ($svc -and $svc.Status -eq 'Running')
$deployedLive = $false

if ($lockedFiles.Count -gt 0 -and (Test-IsElevated) -and ($RestartService -or $wasRunning)) {
    Write-Host "  Stopping VortuVPNCore service to swap updated binaries..." -ForegroundColor Yellow
    Stop-Service VortuVPNCore -Force -ErrorAction SilentlyContinue
    try { (Get-Service VortuVPNCore).WaitForStatus('Stopped', '00:00:15') } catch {}
    Start-Sleep -Milliseconds 350
    $lockedFiles = Test-DirFilesLocked $DistWin
}

if ($lockedFiles.Count -eq 0) {
    Copy-Item -Path (Join-Path $StageWin "*") -Destination $DistWin -Recurse -Force
    if (Test-Path $NextWin) { Remove-Item -Recurse -Force $NextWin -ErrorAction SilentlyContinue }
    $deployedLive = $true
    if ($wasRunning -and (Test-IsElevated)) {
        Write-Host "  Restarting VortuVPNCore service..." -ForegroundColor Yellow
        Start-Service VortuVPNCore -ErrorAction SilentlyContinue
    }
} else {
    if (Test-Path $NextWin) { Remove-Item -Recurse -Force $NextWin }
    New-Item -ItemType Directory -Force -Path $NextWin | Out-Null
    Copy-Item -Path (Join-Path $StageWin "*") -Destination $NextWin -Recurse -Force
    Write-Host ""
    Write-Host "NOTE: dist\VortuVPN has locked file(s) ($($lockedFiles -join ', ')) held by running VortuVPNCore." -ForegroundColor Yellow
    Write-Host "      Fresh complete build was staged safely at: $NextWin" -ForegroundColor Yellow
    Write-Host "      To apply live in an elevated PowerShell:" -ForegroundColor Yellow
    Write-Host "        Stop-Service VortuVPNCore -Force; Copy-Item '$NextWin\*' '$DistWin' -Recurse -Force; Start-Service VortuVPNCore" -ForegroundColor White
}

Remove-Item -Recurse -Force (Join-Path $Root "dist\.staging") -ErrorAction SilentlyContinue

Write-Host ""
Write-Host "Build completed successfully!" -ForegroundColor Green
if ($deployedLive) {
    Write-Host "  Desktop Client: $DistWin\VortuVPN.exe (Updated live)"
} else {
    Write-Host "  Staged Build:   $NextWin\VortuVPN.exe (Ready to swap when service stops)"
}
Write-Host "  Go Tunnel Core: vortuvpn-core.exe (Windows Service + Wintun)"
Write-Host "  C WFP Library:  VortuVPN.Wfp.dll"
Write-Host "  Win Server:     $DistWinServer\vortuvpn-server.exe"
if ($IncludeLinuxServer) {
    Write-Host "  Linux Server:   $DistLinux\vortuvpn-server"
}
