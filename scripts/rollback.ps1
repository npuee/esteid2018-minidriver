<#
.SYNOPSIS
    Rolls back EstEID 2018 Smart Card Minidriver to stock IDEMIA (EestiMinidriver64.dll / EestiMinidriver.dll).
#>
$ErrorActionPreference = "Stop"

$cards = @(
    "Estonian eID Device",
    "Estonian eID Device on Cosmo X"
)

foreach ($card in $cards) {
    $k64 = "HKLM:\SOFTWARE\Microsoft\Cryptography\Calais\SmartCards\$card"
    if (Test-Path $k64) {
        Set-ItemProperty -Path $k64 -Name "80000001" -Value "EestiMinidriver64.dll" -Type String
    }
    $k86 = "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Cryptography\Calais\SmartCards\$card"
    if (Test-Path $k86) {
        Set-ItemProperty -Path $k86 -Name "80000001" -Value "EestiMinidriver.dll" -Type String
    }
}

Write-Output "Rolled back EstEID 2018 minidriver to stock IDEMIA."
