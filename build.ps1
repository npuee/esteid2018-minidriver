$ErrorActionPreference = "Stop"
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $dir

# Read version from version.rc (e.g. 1.1.0.0 -> v1.1.0.0)
$rcText = Get-Content "$dir\version.rc" -Raw
if ($rcText -match 'VALUE\s+"FileVersion",\s*"([^"]+)"') {
    $ver = $Matches[1]
} else {
    $ver = "1.0.0.0"
}
$outRoot = Join-Path $dir "out\v$ver"

$gcc64 = Get-Command x86_64-w64-mingw32-gcc -ErrorAction SilentlyContinue
if (-not $gcc64) {
    $cand = Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages" -Recurse -Filter "x86_64-w64-mingw32-gcc.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cand) { $binDir = $cand.DirectoryName }
} else {
    $binDir = Split-Path -Parent $gcc64.Source
}
if (-not $binDir) { throw "LLVM-MinGW not found." }

New-Item -ItemType Directory -Force -Path "$outRoot\x64","$outRoot\x86" | Out-Null

function Inspect-PE($path) {
    $bytes = [System.IO.File]::ReadAllBytes($path)
    $peOff = [BitConverter]::ToInt32($bytes, 0x3C)
    $optOff = $peOff + 24
    $magic = [BitConverter]::ToUInt16($bytes, $optOff)
    $is64 = ($magic -eq 0x20B)
    $numSec = [BitConverter]::ToUInt16($bytes, $peOff + 6)
    $optSize = [BitConverter]::ToUInt16($bytes, $peOff + 20)
    $secOff = $optOff + $optSize
    $expRva = [BitConverter]::ToUInt32($bytes, $optOff + $(if ($is64) { 112 } else { 96 }))
    $impRva = [BitConverter]::ToUInt32($bytes, $optOff + $(if ($is64) { 120 } else { 104 }))
    function RvaToOff($rva) {
        for ($i = 0; $i -lt $numSec; $i++) {
            $s = $secOff + $i * 40
            $va = [BitConverter]::ToUInt32($bytes, $s + 12)
            $vs = [BitConverter]::ToUInt32($bytes, $s + 8)
            $raw = [BitConverter]::ToUInt32($bytes, $s + 20)
            $rs = [BitConverter]::ToUInt32($bytes, $s + 16)
            if ($rva -ge $va -and $rva -lt ($va + [Math]::Max($vs, $rs))) { return $raw + ($rva - $va) }
        }
        return -1
    }
    $exports = @()
    $eOff = RvaToOff $expRva
    if ($eOff -ge 0) {
        $numNames = [BitConverter]::ToUInt32($bytes, $eOff + 24)
        $nArr = RvaToOff ([BitConverter]::ToUInt32($bytes, $eOff + 32))
        for ($i = 0; $i -lt $numNames; $i++) {
            $no = RvaToOff ([BitConverter]::ToUInt32($bytes, $nArr + $i * 4))
            $end = $no; while ($bytes[$end] -ne 0) { $end++ }
            $exports += [System.Text.Encoding]::ASCII.GetString($bytes, $no, $end - $no)
        }
    }
    $imports = @()
    $off = RvaToOff $impRva
    while ($off -ge 0) {
        $nameRva = [BitConverter]::ToUInt32($bytes, $off + 12)
        if ($nameRva -eq 0) { break }
        $nOff = RvaToOff $nameRva
        $end = $nOff; while ($bytes[$end] -ne 0) { $end++ }
        $imports += [System.Text.Encoding]::ASCII.GetString($bytes, $nOff, $end - $nOff)
        $off += 20
    }
    Write-Host "  Arch:    $(if($is64){'x64'}else{'x86'}) | Size: $((Get-Item $path).Length) bytes"
    Write-Host "  Exports: $($exports -join ', ')"
    Write-Host "  Imports: $($imports -join ', ')"
}

Write-Host "Packing version v$ver into $outRoot ..."

# Build x64
Write-Host "Building x64..."
& "$binDir\x86_64-w64-mingw32-windres.exe" version.rc -O coff -o version_x64.res
if ($LASTEXITCODE -ne 0) { throw "windres x64 failed" }
& "$binDir\x86_64-w64-mingw32-gcc.exe" -O2 -Wall -Wextra -Wno-unknown-pragmas -shared -static-libgcc "-Wl,--kill-at" `
    -o "$outRoot\x64\esteid2018md.dll" esteid2018md.c version_x64.res esteid2018md.def `
    -lwinscard -lcrypt32
if ($LASTEXITCODE -ne 0) { throw "gcc x64 failed" }
Inspect-PE "$outRoot\x64\esteid2018md.dll"

# Build x86
Write-Host "Building x86..."
& "$binDir\i686-w64-mingw32-windres.exe" version.rc -O coff -o version_x86.res
if ($LASTEXITCODE -ne 0) { throw "windres x86 failed" }
& "$binDir\i686-w64-mingw32-gcc.exe" -O2 -Wall -Wextra -Wno-unknown-pragmas -shared -static-libgcc "-Wl,--kill-at" `
    -o "$outRoot\x86\esteid2018md.dll" esteid2018md.c version_x86.res esteid2018md.def `
    -lwinscard -lcrypt32
if ($LASTEXITCODE -ne 0) { throw "gcc x86 failed" }
Inspect-PE "$outRoot\x86\esteid2018md.dll"

Copy-Item "$dir\scripts\deploy.ps1" "$outRoot\deploy.ps1" -Force
Copy-Item "$dir\scripts\rollback.ps1" "$outRoot\rollback.ps1" -Force

Remove-Item version_x64.res, version_x86.res -Force -ErrorAction SilentlyContinue
Write-Host "`nDone! Release folder ready: $outRoot" -ForegroundColor Green
Write-Host "Sign $outRoot\x64\esteid2018md.dll and $outRoot\x86\esteid2018md.dll before deploying." -ForegroundColor Yellow
