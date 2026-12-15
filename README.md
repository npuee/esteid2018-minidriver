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

| Card | ATR | Registry Key | Default Status |
|---|---|---|---|
| EstEID 2018 (IDEMIA Cosmo v8) | `3B DB 96 00 80 B1 FE 45 1F 83 00 12 23 3F 53 65 49 44 0F 90 00 F1` | `Estonian eID Device` | Enabled by `deploy.ps1` |
| EstEID 2018 v2 (IDEMIA Cosmo X) | `3B DC 96 00 80 B1 FE 45 1F 83 00 12 23 3F 54 65 49 44 32 0F 90 00 C3` | `Estonian eID Device on Cosmo X` | Enabled by `deploy.ps1` |
| EstEID 2025 (Thales MAV5.1) | `3B FF 96 00 00 80 31 FE 43 80 31 B8 53 65 49 44 ...` / `3B 8F ...` | `Estonia eID MAV5.1 Card` / `Estonia eID MAV5.1 Card CL` | **Built-in opt-in fallback** (leaves Thales `estgsv4md.dll` untouched unless enabled) |

---

## Where to Get Prebuilt Binaries

All binaries published here are **unsigned** so you can audit the source and code-sign them with your own enterprise / AppLocker certificate:

1. **GitHub Releases (recommended):** Download `esteid2018md-v<version>-unsigned.zip` from the [**Releases**](https://github.com/npuee/esteid2018-minidriver/releases) page. Inside is a versioned folder `v<version>\` containing:
   - `x64\esteid2018md.dll` (for `C:\Windows\System32\`)
   - `x86\esteid2018md.dll` (for `C:\Windows\SysWOW64\`)
   - `deploy.ps1` & `rollback.ps1`
2. **GitHub Actions (latest `main` build):** Open the [**Actions**](https://github.com/npuee/esteid2018-minidriver/actions) tab → click the latest green run → download the `esteid2018md-v<version>-unsigned` artifact.
3. **Build locally:** Run `.\build.ps1` (packs into `out\v<version>\`).

---

## Building From Source

### Option 1 — LLVM-MinGW (PowerShell)
```powershell
winget install -e --id MartinStorsjo.LLVM-MinGW.UCRT
powershell -ExecutionPolicy Bypass -File .\build.ps1
```
Outputs are automatically packed into `out\v<version>\` (e.g. `out\v1.1.0.0\`):
- `out\v1.1.0.0\x64\esteid2018md.dll` (~52 KB)
- `out\v1.1.0.0\x86\esteid2018md.dll` (~47 KB)
- `out\v1.1.0.0\deploy.ps1` & `out\v1.1.0.0\rollback.ps1`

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
$ver = "v1.1.0.0" # folder from Releases zip or out\v<version>
$cert = Get-Item "Cert:\CurrentUser\My\<YOUR_CODESIGN_THUMBPRINT>"
foreach ($f in @("$ver\x64\esteid2018md.dll", "$ver\x86\esteid2018md.dll", "$ver\deploy.ps1", "$ver\rollback.ps1")) {
    Set-AuthenticodeSignature -FilePath $f -Certificate $cert -HashAlgorithm SHA256 -TimestampServer "http://timestamp.digicert.com"
}
```

### 2. Deploy via Group Policy (GPO)

#### Method A — GPO Preferences: Files + Registry *(Recommended)*
Zero scripts, no reboot required, and **self-healing every 90 minutes** — even if a future Open-EID / DigiDoc4 update resets the registry back to `EestiMinidriver64.dll`, Group Policy automatically repairs it.

1. **Stage the signed DLLs on a domain share** readable by `Domain Computers` (e.g. `NETLOGON`):
   ```text
   \\<domain>\NETLOGON\esteid2018md\x64\esteid2018md.dll
   \\<domain>\NETLOGON\esteid2018md\x86\esteid2018md.dll
   ```
2. **Create and link a GPO** in Group Policy Management (`gpmc.msc`) — e.g. `Workstations - EstEID2018 Minidriver` — linked to your pilot workstation OU first (ensure `Domain Computers` has **Read** permission).
3. **Copy the DLLs** via **Computer Configuration → Preferences → Windows Settings → Files** (create 2 items, Action: **`Replace`**):

   | Action | Source file(s) | Destination file |
   |---|---|---|
   | `Replace` | `\\<domain>\NETLOGON\esteid2018md\x64\esteid2018md.dll` | `%SystemRoot%\System32\esteid2018md.dll` |
   | `Replace` | `\\<domain>\NETLOGON\esteid2018md\x86\esteid2018md.dll` | `%SystemRoot%\SysWOW64\esteid2018md.dll` |

   *(Files copied into `System32` / `SysWOW64` automatically inherit Windows default ACLs, which already grant `ALL APPLICATION PACKAGES (S-1-15-2-1): Read & Execute`.)*

4. **Point EstEID 2018 cards to the minidriver** via **Computer Configuration → Preferences → Windows Settings → Registry** (create 4 items, all with Action: **`Update`**, Hive: **`HKEY_LOCAL_MACHINE`**, Value name: **`80000001`**, Value type: **`REG_SZ`**, Value data: **`esteid2018md.dll`**):

   | # | Key Path | Target |
   |---|---|---|
   | 1 | `SOFTWARE\Microsoft\Cryptography\Calais\SmartCards\Estonian eID Device` | Cosmo v8 (64-bit) |
   | 2 | `SOFTWARE\Microsoft\Cryptography\Calais\SmartCards\Estonian eID Device on Cosmo X` | Cosmo X (64-bit) |
   | 3 | `SOFTWARE\WOW6432Node\Microsoft\Cryptography\Calais\SmartCards\Estonian eID Device` | Cosmo v8 (32-bit / WOW64) |
   | 4 | `SOFTWARE\WOW6432Node\Microsoft\Cryptography\Calais\SmartCards\Estonian eID Device on Cosmo X` | Cosmo X (32-bit / WOW64) |

   > **Notes:**
   > - `80000001` is Microsoft's fixed `SCARD_PROVIDER_CARD_MODULE` registry constant (identical on every Windows PC).
   > - **Recommended Item-Level Targeting:** On each of the 4 Registry items, open **Common → Item-level targeting → New Item → Registry Match** (`Match type: Key exists`, Hive: `HKEY_LOCAL_MACHINE`, same Key Path). This ensures GPO only modifies workstations where Open-EID is already installed and never creates incomplete keys.
   > - **EstEID 2025 (Thales `estgsv4md.dll`)** uses `Estonia eID MAV5.1 Card` and is completely untouched.

5. **AppLocker (if DLL Rules are enforced):**
   Under **Computer Configuration → Policies → Windows Settings → Security Settings → Application Control Policies → AppLocker → DLL Rules**, ensure a **Publisher rule** allows your enterprise code-signing certificate (default `%WINDIR%\*` rules also cover `System32`/`SysWOW64`).

6. **Apply & verify on a pilot workstation (no reboot required):**
   ```powershell
   gpupdate /force
   Stop-Process -Name "Microsoft.AAD.BrokerPlugin","ms-teams" -Force -ErrorAction SilentlyContinue

   # Verify registry, signature, and smart card key access
   Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Cryptography\Calais\SmartCards\Estonian eID Device" -Name "80000001"
   Get-AuthenticodeSignature "$env:SystemRoot\System32\esteid2018md.dll" | Select-Object Status, SignerCertificate
   certutil -scinfo -silent
   ```

#### Method B — GPO Computer Startup Script (or SCCM / MECM / PDQ)
If you prefer scripted deployment instead of GPO Preferences:
1. Place the signed `x64\esteid2018md.dll`, `x86\esteid2018md.dll`, and `scripts\deploy.ps1` in `\\<domain>\NETLOGON\esteid2018md\`.
2. In your GPO, open **Computer Configuration → Policies → Windows Settings → Scripts (Startup/Shutdown) → Startup → PowerShell Scripts** and add `\\<domain>\NETLOGON\esteid2018md\deploy.ps1` (runs as `SYSTEM` at startup, handles locked DLL replacement, sets explicit `S-1-15-2-1:(RX)` ACLs, and updates all 4 registry keys idempotently).
   - For SCCM / MECM / PDQ, run as `SYSTEM`:
     ```powershell
     powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\deploy.ps1
     ```

### 3. Optional Emergency Fallback for EstEID 2025 (Thales)
By default, `deploy.ps1` and the GPO above leave **EstEID 2025 (Thales `estgsv4md.dll`)** untouched.
`esteid2018md.dll` v1.1+ includes built-in auto-detection and APDU support for **EstEID 2025** (`THALES_AID`, `DFDD:5007`, `ADF1:3411`, `PIN1 0x81`, `MSE:SET 0xB6` + `PSO:HASH` + `PSO:CDS`).

If stock Thales `estgsv4md.dll` ever fails inside `Microsoft.AAD.BrokerPlugin.exe`, you do **not** need to recompile or re-sign — simply point the EstEID 2025 keys' `80000001` value to `esteid2018md.dll` as well:
```powershell
foreach ($root in @(
    "HKLM:\SOFTWARE\Microsoft\Cryptography\Calais\SmartCards",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Cryptography\Calais\SmartCards"
)) {
    foreach ($card in @("Estonia eID MAV5.1 Card", "Estonia eID MAV5.1 Card CL")) {
        $p = Join-Path $root $card
        if (Test-Path $p) { Set-ItemProperty -Path $p -Name "80000001" -Value "esteid2018md.dll" -Type String }
    }
}
```
*(To revert EstEID 2025 back to stock Thales, set `80000001` back to `estgsv4md.dll`.)*

### 4. Rollback
Once RIA / IDEMIA releases an official AppContainer-safe minidriver:
- **GPO Preferences:** Change the 4 Registry items' Value data back to `EestiMinidriver64.dll` (items 1 & 2) and `EestiMinidriver.dll` (items 3 & 4), then delete the 2 File items (or set Action to `Delete`).
- **Scripted:** Run `scripts\rollback.ps1` elevated (`SYSTEM`).

---

## License

[MIT](LICENSE)
