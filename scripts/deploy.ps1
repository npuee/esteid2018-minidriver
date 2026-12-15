<#
.SYNOPSIS
    Deploys the AppContainer-safe EstEID 2018 Smart Card Minidriver (x64 + x86).
    Safe to run repeatedly via GPO Startup Script, SCCM, or Intune.
    Leaves EstEID 2025 (Thales estgsv4md.dll) untouched.
#>
$ErrorActionPreference = "Stop"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

$src64 = Join-Path $scriptDir "x64\esteid2018md.dll"
$src86 = Join-Path $scriptDir "x86\esteid2018md.dll"
$dst64 = "$env:SystemRoot\System32\esteid2018md.dll"
$dst86 = "$env:SystemRoot\SysWOW64\esteid2018md.dll"

function Install-Dll($src, $dst) {
    if (-not (Test-Path $src)) { throw "Missing source DLL: $src" }
    $needCopy = $true
    if (Test-Path $dst) {
        if ((Get-FileHash $src -Algorithm SHA256).Hash -eq (Get-FileHash $dst -Algorithm SHA256).Hash) {
            $needCopy = $false
        }
    }
    if ($needCopy) {
        if (Test-Path $dst) {
            $old = "$dst.old"
            Remove-Item $old -Force -ErrorAction SilentlyContinue
            try { Move-Item $dst $old -Force } catch { }
        }
        Copy-Item $src $dst -Force
        Remove-Item "$dst.old" -Force -ErrorAction SilentlyContinue
    }
    # Ensure AppContainer processes (ALL APPLICATION PACKAGES) can read & execute the DLL
    & icacls.exe $dst /grant "*S-1-15-2-1:(RX)" | Out-Null
}

Install-Dll $src64 $dst64
if (Test-Path "$env:SystemRoot\SysWOW64") {
    Install-Dll $src86 $dst86
}

$cards = @(
    "Estonian eID Device",
    "Estonian eID Device on Cosmo X"
)
$roots = @(
    "HKLM:\SOFTWARE\Microsoft\Cryptography\Calais\SmartCards",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Cryptography\Calais\SmartCards"
)

foreach ($root in $roots) {
    foreach ($card in $cards) {
        $keyPath = Join-Path $root $card
        if (Test-Path $keyPath) {
            $cur = (Get-ItemProperty -Path $keyPath -Name "80000001" -ErrorAction SilentlyContinue)."80000001"
            if ($cur -ne "esteid2018md.dll") {
                Set-ItemProperty -Path $keyPath -Name "80000001" -Value "esteid2018md.dll" -Type String
            }
        }
    }
}

Write-Output "esteid2018md.dll deployed successfully."
