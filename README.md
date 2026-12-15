# EstEID 2018 AppContainer-Safe Windows Smart Card Minidriver

A minimal, zero-dependency, read-only Windows Smart Card Minidriver (CardMod v6) for Estonian ID-cards (**EstEID 2018 / IDEMIA Cosmo v8 & Cosmo X**, `ECDSA P-384`), built specifically to work inside **Windows AppContainer** processes such as **Microsoft Teams (New)**, **Microsoft 365 Office desktop apps**, and **Classic Outlook's Teams Meeting Add-in** via Windows Web Account Manager (`Microsoft.AAD.BrokerPlugin.exe`).

> **Disclaimer:** Independent open-source workaround intended for organizations deploying Microsoft Entra ID Certificate-Based Authentication (CBA) on non-Entra-joined Windows PCs while waiting for an official AppContainer-safe minidriver update from RIA / IDEMIA. **EstEID 2025 (Thales `estgsv4md.dll`)** is untouched.

---

## Why This Exists

When authenticating to **Microsoft Entra ID CBA** on non-Entra-joined Windows 11 machines:
- **Browsers (Chrome / Edge)** run as standard Win32 processes and work normally with `ESTEID2018` cards.
- **New Microsoft Teams**, **M365 Office desktop apps**, and **Outlook's Teams Meeting Add-in** authenticate through Windows Web Account Manager (**WAM**, `Microsoft.AAD.BrokerPlugin.exe`), which runs inside a restricted **AppContainer** sandbox.
- Inside `Microsoft.AAD.BrokerPlugin.exe`, `scksp.dll` loads the card's minidriver DLL in-process:
  - Stock **IDEMIA** (`EestiMinidriver64.dll` / `idplug-eesti-minidriver64.dll` v2.4.0.865) fails during `NCryptOpenKey` with `0x8010001F` (`SCARD_E_UNEXPECTED`) before showing the PIN1 dialog, causing Entra ID to display *"Certificate not detected"* (*"Serti ei tuvastatud"*).
  - **OpenSC 0.27.1** (`opensc-minidriver.dll`) fails inside `Microsoft.AAD.BrokerPlugin.exe` with `0x57` (`ERROR_INVALID_PARAMETER`).
- WAM + `scksp.dll` itself **fully supports `ECDSA P-384`** inside AppContainer (verified independently with YubiKey PIV `ECCP384` + `ykmd.dll`) — the incompatibility is in the minidriver's AppContainer footprint.

---

## Design & Security Properties

- **Tiny, auditable single-file C implementation** ([esteid2018md.c](esteid2018md.c), ~730 lines) + clean-room public ABI header ([cardmod_min.h](cardmod_min.h)).
- **Minimal PE imports:** `WinSCard.dll`, `CRYPT32.dll`, `KERNEL32.dll`, and Windows inbox UCRT (`api-ms-win-crt-*`) only — zero `COMCTL32`, zero `WTSAPI32`, zero `USER32`, zero `SHELL32`, zero OpenSSL.
- **Read-only & zero side effects:** No disk I/O, no registry reads/writes, no network calls, no threads, no custom UI.
- **PIN handling:** Checks PIN length (`4..12`) before sending `VERIFY` so invalid lengths never waste card retry attempts, handles `63Cx` / `6983` retry counters, and clears PIN buffers immediately with `SecureZeroMemory`.
- **Drop-in container naming:** Uses IDEMIA's exact container name format (`Authentication 01 (<docnr>)`) so existing cached certificates in `Cert:\CurrentUser\My` match immediately.
- **DigiDoc4 unaffected:** DigiDoc4 and Web eID talk directly to the smart card over PC/SC (not via the Windows minidriver), so PIN2 signing continues working unchanged.
- **EstEID 2025 unaffected:** Only registers on `Estonian eID Device` (Cosmo v8) and `Estonian eID Device on Cosmo X` — leaves Thales `Estonia eID MAV5.1 Card` (`estgsv4md.dll`) untouched.

---

## Supported Cards

| Card | ATR | Registry Key |
|---|---|---|
| EstEID 2018 (IDEMIA Cosmo v8) | `3B DB 96 00 80 B1 FE 45 1F 83 00 12 23 3F 53 65 49 44 0F 90 00 F1` | `Estonian eID Device` |
| EstEID 2018 v2 (IDEMIA Cosmo X) | `3B DC 96 00 80 B1 FE 45 1F 83 00 12 23 3F 54 65 49 44 32 0F 90 00 C3` | `Estonian eID Device on Cosmo X` |

---

## Building From Source

### Option 1 — LLVM-MinGW (PowerShell)
```powershell
winget install -e --id MartinStorsjo.LLVM-MinGW.UCRT
powershell -ExecutionPolicy Bypass -File .\build.ps1
```
Outputs:
- `out\x64\esteid2018md.dll` (~51 KB)
- `out\x86\esteid2018md.dll` (~45 KB)

### Option 2 — Microsoft Visual Studio (`cl.exe`)
From an **x64 Native Tools Command Prompt** (repeat from **x86 Native Tools Command Prompt** for 32-bit):
```cmd
rc /fo version.res version.rc
cl /O2 /W4 /LD /MT esteid2018md.c version.res /Fe:esteid2018md.dll /link /DEF:esteid2018md.def winscard.lib crypt32.lib
```

---

## Signing & Enterprise Deployment

> **Note:** On machines with **Smart App Control** enabled, unsigned or internal-CA-signed DLLs are blocked by Windows (`0xC0E90002`). On enterprise workstations using **AppLocker** (with Smart App Control off), sign both DLLs with your enterprise code-signing certificate.

### 1. Code-Sign Both DLLs (and Scripts if Required)
```powershell
$cert = Get-Item "Cert:\CurrentUser\My\<YOUR_CODESIGN_THUMBPRINT>"
foreach ($f in @("out\x64\esteid2018md.dll", "out\x86\esteid2018md.dll", "scripts\deploy.ps1", "scripts\rollback.ps1")) {
    Set-AuthenticodeSignature -FilePath $f -Certificate $cert -HashAlgorithm SHA256 -TimestampServer "http://timestamp.digicert.com"
}
```

### 2. Deploy via Group Policy Preferences (Recommended)
GPO Preferences self-heal every 90 minutes, so future Open-EID / DigiDoc4 updates will not revert the minidriver back to stock IDEMIA:

1. Copy signed `x64\esteid2018md.dll` and `x86\esteid2018md.dll` to a read-only share accessible by `Domain Computers`.
2. **Computer Configuration → Preferences → Windows Settings → Files** (`Replace`):
   - `x64\esteid2018md.dll` → `%SystemRoot%\System32\esteid2018md.dll`
   - `x86\esteid2018md.dll` → `%SystemRoot%\SysWOW64\esteid2018md.dll`
3. **Computer Configuration → Preferences → Windows Settings → Registry** (`Update`, `REG_SZ`, Value name: `80000001`, Value data: `esteid2018md.dll`):
   - `HKLM\SOFTWARE\Microsoft\Cryptography\Calais\SmartCards\Estonian eID Device`
   - `HKLM\SOFTWARE\Microsoft\Cryptography\Calais\SmartCards\Estonian eID Device on Cosmo X`
   - `HKLM\SOFTWARE\WOW6432Node\Microsoft\Cryptography\Calais\SmartCards\Estonian eID Device`
   - `HKLM\SOFTWARE\WOW6432Node\Microsoft\Cryptography\Calais\SmartCards\Estonian eID Device on Cosmo X`

### 3. Deploy via Script (SCCM / MECM / PDQ / GPO Startup Script)
Place the signed `x64\esteid2018md.dll`, `x86\esteid2018md.dll`, and `scripts\deploy.ps1` in one folder and run as `SYSTEM`:
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\deploy.ps1
```

### 4. Rollback
Run `scripts\rollback.ps1` elevated (or revert the 4 GPO Registry items back to `EestiMinidriver64.dll` / `EestiMinidriver.dll`).

---

## License

[MIT](LICENSE)
