# Personal Security Product

Sean Pierce

As normal computer user, I've always been a little miffed that I don't have a basic awareness of who is remotely accessing/scanning/attacking my machine. So I created this program to simply notify me of the most obvious events I would want to know about. I'm making/testing this as I go along and I add things when something jumps out to me as an attacker. I'm not implementing a stig checker / attack surface analyzer but I will list remote access oriented things such as LocalAccountTokenFilterPolicy. Everything here is just a PoC; When I get serious I will re-implement it as a service, with a real installer and updater.

## Download
[Latest Version Here](https://github.com/securesean/PSP/releases)

## Features:
- Can be installed into `%ProgramFiles%\PSP` as a persistent Windows Service (`-install` / `-uninstall`, automatically copying the binaries and local dependencies on install and deleting the installed files on uninstall) running as `SYSTEM` (`PSPService`) with a separate user-mode notification agent (`PSP_Notifier.exe`) that displays Toast notifications and a live system tray status icon (green when running, amber when starting/stopping or degraded, red when stopped/not running) with quick actions to manage the service and open logs
- Structured rule engine (`RuleEngine` & `%ProgramData%\PSP_Logs\rules_config.json`) for evaluating logon exclusions, process filters, and well-known group SIDs
- `-SecurityEvaluation` mode: performs comprehensive host security evaluation including WinRM/RDP/SMB/SSH status, STIG checks on Guest and RID 500 Administrator accounts, `LocalAccountTokenFilterPolicy`, direct and recursive local/domain Administrator and Remote Access group membership enumeration, weird/unquoted service binary path detection, active TCP listening ports mapped to processes and Windows Services, `Security System Extension` audit status, Sysinternals Autoruns launcher (`-autoruns`), and exports the full report as a pretty-printed JSON file (`PSP_SecurityEvaluation.json`) on the user's Desktop
- `-Lockdown` mode: records the original state of remote access services (`WinRM`, `LanmanServer`, `TermService`, `sshd`), stops any that are running, binds honeypot listeners on their ports to block and alert on connection attempts, and automatically restores all services back to their original state when Lockdown mode is stopped
- Built-in self-performance and memory bloat monitor (`SelfPerformanceMonitor`) that tracks Working Set, Private Memory, Managed Heap, Handles, and Thread counts, bounded event caching, and automatic GC reclamation
- Real-time system state monitoring (`SystemStateMonitor`): alerts if `LocalAccountTokenFilterPolicy` registry value is modified, if Windows Firewall is disabled on any profile, if an inbound allow Firewall rule is added, or if a Windows Service starts listening on a new TCP port; also supports automatically downloading and installing Sysmon (`-sysmon`)
- Listens on common ports (`80`, `443`, `22`) to detect and alert on attempted port scanning / unauthorized connections, and automatically performs reverse DNS hostname resolution and a basic TCP port scan against the connecting host
- When something attempts to remotely accessing/scanning/attacking my machine a toast notification will notify the user
- Full details are writen to `%ProgramData%\PSP_Logs` (with explicit `yyyy-MM-dd HH:mm:ss` timestamps and dedicated crash/exception diagnostics in `PSP_CrashLog.txt`)
- Toast on-click event opens the xml log, and Toast notifications include custom notification sound, app & button icons, a **"Never show this again"** button, and contextual default response actions (**Block IP**, **Kill Service**, **Check VT for Exe**, **Scan YARA / Watch**, **Logoff & Reset Pass**, and **Launch Autoruns**)
- Includes and displays a Basic License & EULA (`LICENSE.txt` and `--license` / `--eula` flag, plus automatic first-run display)
- `--test` runs real (non-simulated) end-to-end self-tests (creating real test accounts, performing real network/explicit-credential logons, and installing a real temporary Windows Service) and automatically enables missing Windows Audit Policy subcategories (such as `Security System Extension` via `auditpol.exe`) when events like `4697` are not yet enabled
- Supported Events:
   - 4624 - Logon Success 
   - 4625 - Logon Failed 
   - 4697 - Service Installed
   - 1102 - Security Log Cleared
   - 4798 - Local User Group Membership Enumerated
   - 4799 - Security-Enabled Local Group Membership Enumerated
   - 4726 - User Deleted
   - 4720 - User Created
   - 4722 - User Enabled
   - 4732 - User Added To Group
   - 4622 - Lsass Loaded Package
   - 4614 - Notifcation Package Loaded
   - 4611 - Lsass Logon
   - 4610 - Lsass Loaded Auth Package
   - 4648 - User Logon With Creds
   - 4724 - Password Reset
   - 4656 / 4663 - Securable Object Accessed: automatically deploys and audits SACL canary files for common cryptocurrency wallets (`Bitcoin\wallet.dat`, `Ethereum\keystore`, `Electrum`, `Exodus`, `Atomic`, `Coinomi`, `Monero`) and `Vivaldi` / `Helium` browser `Cookies` databases (with Toast response buttons to **Kill Process**, **Disconnect Network** — followed by a restore Toast offering **Restore Network** or **Restore + Firewall Exe** — and check **VT**), as well as `SAM`, `LSASS`, and `HKLM\SOFTWARE\PSP_Canary`
   - 4672 / 4673 / 4674 - Sensitive Privilege Assignment & Use (`SeDebugPrivilege`, `SeLoadDriverPrivilege`, `SeTakeOwnershipPrivilege`)
   - 4688 - Suspicious Process Creation (TODO: Look at DeepBlueCLI / BST command-line indicators / rundll.exe without arguements, single file executables)
   - 4728 / 4756 - User Added to Global / Universal Security Group
   - System Log: 104 (Log Cleared), 7030 (Interactive Service), 7036 (Security Service Stopped), 7040 (Service Start Type Changed), 7045 (New Service Installed)
   - Application Log: 2, 1033, 1107 (Suspicious installer / application events)
   - AppLocker: 8003, 8004, 8006, 8007 (Blocked EXE, DLL, MSI, or Script execution)
   - PowerShell Operational: 4103, 4104 (Suspicious PowerShell Script Block / Module execution)
   - WinRM Operational: 91 (Remote WSMan Shell creation)
   - Sysmon Operational (`%ProgramData%\PSP_Logs\sysmon_tuning.json`, hot-reloaded automatically with preset profiles `Balanced`, `Strict`, `Minimal`, one-click **Mute Proc** / **Disable Rule** toast tuning buttons, system tray **Tune Sysmon Rules...** shortcut, and matching Sysmon XML config generator `-sysmon-config` / `-sysmon-apply`):
     - `1` (Process Creation: LOLBin indicators, suspicious parent-child chains, staging path execution)
     - `2` (FileCreateTime: Timestomping detection with configurable time-delta threshold)
     - `3` (NetworkConnect: Outbound connections from monitored LOLBins / rare network processes)
     - `4` & `16` (Sysmon Service State / Config Tampering)
     - `6` (DriverLoad: BYOVD vulnerable driver names/hashes, unsigned drivers, suspicious paths)
     - `7` (ImageLoad: DLL Sideloading from user-writable paths & Unmanaged .NET / reflective CLR loading)
     - `8` (CreateRemoteThread: Remote thread process injection)
     - `9` (RawAccessRead: Direct raw disk reads for SAM / NTDS.dit theft)
     - `10` (ProcessAccess: LSASS credential dumping masks & MiniDump CallTrace markers)
     - `12`, `13`, `14` (RegistryEvent: Run keys, Winlogon, AppInit_DLLs, IFEO, COM hijacking, Defender/AMSI/WDigest weakening)
     - `15` (FileCreateStreamHash: Hidden NTFS Alternate Data Streams & risky `Zone.Identifier` download URLs)
     - `17`, `18` (PipeEvent: Cobalt Strike / Sliver / PsExec named pipes & non-browser `mojo` pipe spoofing)
     - `19`, `20`, `21` (WmiEvent: Fileless WMI Event Subscription persistence)
     - `22` (DnsQuery: LOLBin DNS lookups, paste/C2 domains, and length/Shannon-entropy DNS tunneling)
     - `23`, `26` (FileDelete / FileDeleteDetected: Anti-forensics deletion of `.evtx` logs, Prefetch `.pf`, and staging files)
     - `25` (ProcessTampering: Process hollowing & herpaderping)
     - `27`, `29` (FileBlockExecutable / FileExecutableDetected: Blocked or dropped PEs in webroots / staging folders)
     - `28` (FileBlockShredding: Wiper / file-shredding protection)

![RemoteLogon](assets/RemoteLogon.png)

![ServiceInstall](assets/ServiceInstall.png)

![ServiceInstall](assets/AddedToGroup.png)

## How to Install
- Double-click `install.bat` (or run `PSP_Console.exe -install` from an Administrator prompt) to automatically request elevation, unblock downloaded release files, copy PSP and its dependencies to `%ProgramFiles%\PSP`, install and start the `PSPService` Windows Service from that directory, and register the user-mode toast agent (`PSP_Notifier.exe`) to run at user logon (use `PSP_Console.exe -uninstall` to stop/remove the service and delete the installed files)
- Or double click `PSP_Console.exe` to run interactively in console mode (it will pop a UAC prompt and launch `PSP_Notifier.exe` in user mode)
- Enable "Security System Extension" to support these events: https://www.windows-security.org/b355febe2c7a2ae1eaba46c4470d6d4a/security-system-extension . See if your machine is already collecting them with the command: `AuditPol /get /category:* | grep "Security System Extension"` By default it will say, "No Auditing". We (probably) need it to say, "Success"
 - Inspired based on: https://www.stigviewer.com/stig/windows_7/2017-12-01/finding/V-26556 Fix Text (F-29805r1_fix)
 - GUI - secpol.msc  https://docs.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/how-to-configure-security-policy-settings enable "Audit Security System Extension" . C# - https://docs.microsoft.com/en-us/dotnet/api/system.security.accesscontrol.filesystemauditrule?view=net-6.0
 - GUI - gpedit.msc: Computer Configuration\Windows Settings\Advanced Audit Policy Configuration\System -> "Audit Security System Extension"
WARNING: I am not a Windows Logging expert and I have observed that making these changes via the GUI will supress other events


## Sysmon Detections, Setup & Tuning

PSP's Sysmon engine is built to be **turn-key out of the box** — the default `Balanced` profile prioritizes **high true-positive, low false-positive** detections so typical users (browsing, gaming, Office, Electron apps, auto-updaters, Windows Update) are rarely bothered while real post-exploitation activity (LSASS dumping, process hollowing, BYOVD drivers, WMI persistence, C2 named pipes, LOLBin abuse, DLL sideloading, raw disk theft, and anti-forensics) triggers immediate alerts.

### Fresh Setup (Sysmon Not Installed Yet)
Run from an elevated Administrator prompt:
```cmd
PSP_Console.exe -sysmon
```
This downloads Sysinternals Sysmon, generates PSP's scoped, low-noise Schema 4.90 XML configuration (`%ProgramData%\PSP_Logs\psp_sysmon_config.xml`), and installs Sysmon with it so all enabled detections work immediately.

### Systems That Already Have Sysmon Installed
Because Sysmon only emits events enabled by its active XML configuration, a bare Sysmon install (`Sysmon64 -i`) or a third-party Sysmon config may silently omit Event IDs that PSP relies on (such as `ProcessAccess` 10, `CreateRemoteThread` 8, `WmiEvent` 19–21, `PipeEvent` 17–18, or `ProcessTampering` 25).

PSP handles this automatically and gives you three ways to handle existing Sysmon setups:
1. **Automatic Startup Coverage Audit:** Whenever PSP starts, it inspects the active Sysmon configuration (via `Sysmon -c`, Registry `SysmonDrv\Parameters`, and Event ID `16`). If active Sysmon is missing events required by PSP's enabled rules, PSP logs the exact gaps and displays a one-time warning Toast with a one-click **Apply PSP Config** button (or **Don't show** if you prefer to keep your existing config as-is).
2. **Audit Coverage Manually:** See a per-rule breakdown (`COVERED`, `CUSTOM FILTER`, `MISSING IN SYSMON`, or `DISABLED IN PSP`):
   ```cmd
   PSP_Console.exe -sysmon-audit
   ```
3. **Apply or Non-Destructively Merge:**
   - **Replace with PSP's low-FP Sysmon config:**
     ```cmd
     PSP_Console.exe -sysmon-apply
     ```
   - **Keep your existing Sysmon XML (e.g. SwiftOnSecurity / Sysmon Modular) and merge PSP's rules into it:**
     ```cmd
     PSP_Console.exe -sysmon-merge C:\Path\To\your_sysmon_config.xml
     PSP_Console.exe -sysmon-apply "%ProgramData%\PSP_Logs\psp_sysmon_merged.xml"
     ```
     Merging wraps/preserves all existing rules, upgrades `schemaversion` to `4.90` if older, and appends PSP's `<RuleGroup name="PSP_...">` blocks idempotently (re-running replaces only prior `PSP_*` groups).

### Easy Ways to Tune (When Needed)
You shouldn't need to tune anything for normal desktop use, but if an uncommon tool or workflow triggers a false positive, you can adjust rules in seconds:

1. **One-Click from Alert Toasts:** Click **Mute Proc** on any Sysmon alert Toast to immediately exclude that process from that rule in `sysmon_tuning.json` (hot-reloaded automatically without restarting the service), or click **Disable Rule** / **Don't show**.
2. **Edit JSON Live (Hot-Reloaded):** Right-click the PSP system tray icon and choose **Tune Sysmon Rules...** (or run `PSP_Console.exe -sysmon-tune`) to open `%ProgramData%\PSP_Logs\sysmon_tuning.json` in Notepad. Edits take effect immediately — PSP automatically reloads the config (even if Notepad adds a UTF-8 BOM) and dynamically updates its Sysmon Event Log XPath subscription.
3. **CLI Tuning Commands:**
   ```cmd
   PSP_Console.exe -sysmon-list                            # View all 19 rules, Event IDs, status, severity, cooldowns & exclusions
   PSP_Console.exe -sysmon-profile Minimal                 # Switch preset: Balanced (default turn-key), Strict, or Minimal
   PSP_Console.exe -sysmon-disable Timestomping            # Disable a single rule (or 'all')
   PSP_Console.exe -sysmon-enable Timestomping             # Re-enable a single rule (or 'all')
   PSP_Console.exe -sysmon-exclude LsassMemoryAccess MyTool.exe   # Exclude a process/wildcard from a rule (or 'global')
   PSP_Console.exe -sysmon-config                          # Regenerate psp_sysmon_config.xml from sysmon_tuning.json
   PSP_Console.exe -sysmon-apply                           # Regenerate & hot-update Sysmon's live XML configuration
   ```
4. **Preset Profiles:**
   - **`Balanced` (Default / Turn-Key):** High-confidence, low-FP thresholds designed for everyday Windows users (scopes `Run`/COM registry alerts to suspicious payloads, limits `CreateRemoteThread` to high-value OS targets, suppresses Microsoft-signed benign sources, excludes Electron `mojo` pipes outside `System32`, ignores private LAN/CRL/CDN traffic, and limits PE drop alerts to abnormal staging/webroot/Startup folders).
   - **`Minimal`:** Only the highest-severity, lowest-noise detections (LSASS dumping, process tampering, BYOVD drivers, WMI persistence, C2 pipes, raw disk reads, file shredding, Sysmon tampering, and high-confidence process/registry abuse).
   - **`Strict`:** Broadest visibility for threat hunting or high-security hosts (alerts on all `Run`/COM writes, private-IP LOLBin connections, non-high-priority remote threads, broader temp/ProgramData drops, and lower DNS tunneling & timestomping thresholds).

### Verifying Detections (Self-Test Suite)
Run the offline Sysmon verification suite at any time to test True-Positive triggers, False-Positive suppression (everyday apps like Steam, Chrome, Discord, Electron, FFmpeg, OCSP/CDN lookups), tuning controls, JSON/BOM reload, Sysmon config coverage auditing, and XML merging:
```cmd
PSP_Console.exe -sysmon-test
```


## How to Compile:

### Visual Studio GUI:
- Right click on the project in the "Solution Explorer" and choose, "Manage NuGet Packages" and install, "Microsoft.Toolkit.Uwp.Notifications"
- Select **Release** configuration and click **Build Solution**

### Release Build Script (Recommended for GitHub Releases):
Requires Visual Studio or Visual Studio Build Tools with MSBuild (NuGet packages and `.NET Framework 4.7.2` reference assemblies are restored automatically).

From PowerShell at the repository root:
```powershell
.\build.ps1
```
This builds deterministic Release binaries (`PSP_Console.exe`, `PSP_Notifier.exe`, `PSP_Console.exe.config`, `install.bat`, and required runtime DLLs) directly into the project root `bin\` directory, strips all PDB/symbol/documentation sidecar files and `Zone.Identifier` streams, verifies that no PDB paths, CodeView debug entries, Rich headers, or local build paths are embedded in the binaries, and prints SHA-256 hashes so you can zip `bin\` directly for a GitHub Release. Pass `-SkipRestore` for offline rebuilds when packages are already cached.

### Command Line (Manual MSBuild):
**PowerShell** (from the repository root):
```powershell
# Locate MSBuild via vswhere (supports Visual Studio and standalone Build Tools) and build Release binaries without PDB symbols or embedded build paths:
$msbuild = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.Component.MSBuild -find "MSBuild\**\Bin\MSBuild.exe" | Select-Object -First 1
& $msbuild PSP_Console.sln /t:Clean,Restore,Build /p:Configuration=Release /p:DebugType=none /p:DebugSymbols=false /p:AllowedReferenceRelatedFileExtensions=-
```

**Developer Command Prompt for Visual Studio** (from the repository root):
```cmd
msbuild PSP_Console.sln /t:Clean,Restore,Build /p:Configuration=Release /p:DebugType=none /p:DebugSymbols=false /p:AllowedReferenceRelatedFileExtensions=-
```

Manual MSBuild outputs compiled release binaries to `PSP_Console\bin\Release\` (or `PSP_Console\bin\Debug\` when passing `/p:Configuration=Debug`).

# TODO - Possible Future
- Subscribe to events on a remote computer: https://docs.microsoft.com/en-us/previous-versions/bb671202(v=vs.90)?redirectedfrom=MSDN
- Support self-installing on a remote system
- Send toast notications to a remote computer
- Perhaps look at implementing good basic perodic execution rules? (Example: High Entropy file names, single letter executables, known malicious exe names, known malicious pipe names, or rundll32 without any arguements, etc.)
- Other periodic checks (pre-fetch files deleted)
- Vaccine capabilitiy - launch known analysis tool file names, mutex's
- Perhaps look at what a local sigma instance might look like?
- Pull down public domain/ip known malicious ip's/domains and alert if nework detections happen to them. Could leverage intel from https://strontic.github.io/xcyclopedia/


## Credits
Icon from: https://icon-icons.com/download/127074/ICO/512/
