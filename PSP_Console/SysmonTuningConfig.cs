using System;
using System.Collections.Generic;
using System.Runtime.Serialization;

namespace PSP_Console
{
    public static class SysmonRuleNames
    {
        public const string ProcessCreation = "ProcessCreation";
        public const string Timestomping = "Timestomping";
        public const string SuspiciousNetworkConnect = "SuspiciousNetworkConnect";
        public const string SysmonTampering = "SysmonTampering";
        public const string VulnerableDriverLoad = "VulnerableDriverLoad";
        public const string DllSideloading = "DllSideloading";
        public const string UnmanagedDotNetLoad = "UnmanagedDotNetLoad";
        public const string RemoteThreadInjection = "RemoteThreadInjection";
        public const string RawDiskRead = "RawDiskRead";
        public const string LsassMemoryAccess = "LsassMemoryAccess";
        public const string RegistryPersistence = "RegistryPersistence";
        public const string AlternateDataStreams = "AlternateDataStreams";
        public const string SuspiciousNamedPipes = "SuspiciousNamedPipes";
        public const string WmiPersistence = "WmiPersistence";
        public const string SuspiciousDnsQuery = "SuspiciousDnsQuery";
        public const string SuspiciousFileDeletion = "SuspiciousFileDeletion";
        public const string ProcessTampering = "ProcessTampering";
        public const string ExecutableDropOrBlock = "ExecutableDropOrBlock";
        public const string FileShreddingBlocked = "FileShreddingBlocked";
    }

    [DataContract]
    public class SysmonRuleBase
    {
        [DataMember(Order = 1)]
        public bool Enabled { get; set; } = true;

        [DataMember(Order = 2)]
        public string Severity { get; set; } = "High";

        [DataMember(Order = 3)]
        public int CooldownSeconds { get; set; } = 60;

        [DataMember(Order = 4)]
        public List<string> ExcludedProcesses { get; set; } = new List<string>();

        [DataMember(Order = 5)]
        public string Notes { get; set; } = "";
    }

    [DataContract]
    public class ProcessCreationRuleConfig : SysmonRuleBase
    {
        [DataMember(Order = 10)]
        public List<string> SuspiciousIndicators { get; set; } = new List<string>();

        [DataMember(Order = 11)]
        public List<string> SuspiciousParentChildChains { get; set; } = new List<string>();

        [DataMember(Order = 12)]
        public bool AlertOnSuspiciousPaths { get; set; } = true;

        [DataMember(Order = 13)]
        public List<string> SuspiciousImagePaths { get; set; } = new List<string>();

        [DataMember(Order = 14)]
        public bool SuppressMicrosoftSignedForPathAlerts { get; set; } = true;
    }

    [DataContract]
    public class TimestompingRuleConfig : SysmonRuleBase
    {
        [DataMember(Order = 10)]
        public double MinTimeDeltaHours { get; set; } = 168.0;

        [DataMember(Order = 11)]
        public List<string> TargetExtensions { get; set; } = new List<string>();

        [DataMember(Order = 12)]
        public bool OnlyAlertOnSensitivePaths { get; set; } = true;

        [DataMember(Order = 13)]
        public List<string> SensitiveTargetPaths { get; set; } = new List<string>();

        [DataMember(Order = 14)]
        public List<string> ExcludedPaths { get; set; } = new List<string>();

        [DataMember(Order = 15)]
        public bool SuppressMicrosoftSignedSources { get; set; } = true;
    }

    [DataContract]
    public class NetworkConnectRuleConfig : SysmonRuleBase
    {
        [DataMember(Order = 10)]
        public List<string> MonitoredProcesses { get; set; } = new List<string>();

        [DataMember(Order = 11)]
        public bool IgnorePrivateIps { get; set; } = true;

        [DataMember(Order = 12)]
        public List<string> ExcludedDestinationIps { get; set; } = new List<string>();

        [DataMember(Order = 13)]
        public List<string> ExcludedDestinationHostnames { get; set; } = new List<string>();

        [DataMember(Order = 14)]
        public List<int> ExcludedDestinationPorts { get; set; } = new List<int>();
    }

    [DataContract]
    public class SysmonTamperingRuleConfig : SysmonRuleBase
    {
        [DataMember(Order = 10)]
        public bool AlertOnServiceStateChange { get; set; } = true;

        [DataMember(Order = 11)]
        public bool AlertOnlyOnServiceStop { get; set; } = true;

        [DataMember(Order = 12)]
        public bool AlertOnConfigChange { get; set; } = true;
    }

    [DataContract]
    public class VulnerableDriverLoadRuleConfig : SysmonRuleBase
    {
        [DataMember(Order = 10)]
        public bool AlertOnUnsignedDrivers { get; set; } = true;

        [DataMember(Order = 11)]
        public bool AlertOnInvalidSignatureStatus { get; set; } = true;

        [DataMember(Order = 12)]
        public List<string> SuspiciousDriverPaths { get; set; } = new List<string>();

        [DataMember(Order = 13)]
        public List<string> VulnerableDriverNames { get; set; } = new List<string>();

        [DataMember(Order = 14)]
        public List<string> VulnerableDriverHashes { get; set; } = new List<string>();

        [DataMember(Order = 15)]
        public List<string> ExcludedDrivers { get; set; } = new List<string>();
    }

    [DataContract]
    public class DllSideloadingRuleConfig : SysmonRuleBase
    {
        [DataMember(Order = 10)]
        public bool RequireMicrosoftSignedHostProcess { get; set; } = true;

        [DataMember(Order = 11)]
        public List<string> SuspiciousDllPaths { get; set; } = new List<string>();

        [DataMember(Order = 12)]
        public List<string> ExcludedDllNames { get; set; } = new List<string>();
    }

    [DataContract]
    public class UnmanagedDotNetRuleConfig : SysmonRuleBase
    {
        [DataMember(Order = 10)]
        public List<string> NativeNonDotNetProcesses { get; set; } = new List<string>();

        [DataMember(Order = 11)]
        public List<string> DotNetIndicatorDlls { get; set; } = new List<string>();
    }

    [DataContract]
    public class RemoteThreadInjectionRuleConfig : SysmonRuleBase
    {
        [DataMember(Order = 10)]
        public bool AlertOnlyOnHighPriorityTargets { get; set; } = true;

        [DataMember(Order = 11)]
        public bool SuppressMicrosoftSignedSources { get; set; } = true;

        [DataMember(Order = 12)]
        public List<string> HighPriorityTargets { get; set; } = new List<string>();

        [DataMember(Order = 13)]
        public List<string> ExcludedTargetProcesses { get; set; } = new List<string>();
    }

    [DataContract]
    public class RawDiskReadRuleConfig : SysmonRuleBase
    {
        [DataMember(Order = 10)]
        public List<string> TargetDevicePatterns { get; set; } = new List<string>();

        [DataMember(Order = 11)]
        public bool SuppressMicrosoftSignedSources { get; set; } = true;
    }

    [DataContract]
    public class LsassMemoryAccessRuleConfig : SysmonRuleBase
    {
        [DataMember(Order = 10)]
        public List<string> TargetImages { get; set; } = new List<string>();

        [DataMember(Order = 11)]
        public List<string> SensitiveAccessMasks { get; set; } = new List<string>();

        [DataMember(Order = 12)]
        public bool CheckVmReadBitmask { get; set; } = true;

        [DataMember(Order = 13)]
        public List<string> HighConfidenceCallTraceMarkers { get; set; } = new List<string>();

        [DataMember(Order = 14)]
        public List<string> SecondaryCallTraceMarkers { get; set; } = new List<string>();

        [DataMember(Order = 15)]
        public bool SuppressMicrosoftSignedSources { get; set; } = true;
    }

    [DataContract]
    public class RegistryPersistenceRuleConfig : SysmonRuleBase
    {
        [DataMember(Order = 10)]
        public List<string> WatchedRegistryPatterns { get; set; } = new List<string>();

        [DataMember(Order = 11)]
        public bool RequireSuspiciousDetailsForValueScopedKeys { get; set; } = true;

        [DataMember(Order = 12)]
        public List<string> ValueScopedRegistryPatterns { get; set; } = new List<string>();

        [DataMember(Order = 13)]
        public List<string> SuspiciousValueIndicators { get; set; } = new List<string>();

        [DataMember(Order = 14)]
        public List<string> ExcludedTargetPatterns { get; set; } = new List<string>();
    }

    [DataContract]
    public class AlternateDataStreamsRuleConfig : SysmonRuleBase
    {
        [DataMember(Order = 10)]
        public bool AlertOnNonZoneIdentifierStreams { get; set; } = true;

        [DataMember(Order = 11)]
        public bool AlertOnSuspiciousZoneIdentifierDownloads { get; set; } = true;

        [DataMember(Order = 12)]
        public bool RequireRiskyExtensionForZoneIdentifier { get; set; } = true;

        [DataMember(Order = 13)]
        public List<string> SuspiciousDownloadExtensions { get; set; } = new List<string>();

        [DataMember(Order = 14)]
        public List<string> SuspiciousUrlIndicators { get; set; } = new List<string>();

        [DataMember(Order = 15)]
        public List<string> ExcludedStreamNames { get; set; } = new List<string>();
    }

    [DataContract]
    public class NamedPipeRuleConfig : SysmonRuleBase
    {
        [DataMember(Order = 10)]
        public List<string> SuspiciousPipePatterns { get; set; } = new List<string>();

        [DataMember(Order = 11)]
        public bool OnlyAlertBrowserPipesFromSystemBinaries { get; set; } = true;

        [DataMember(Order = 12)]
        public List<string> BrowserOnlyPipePatterns { get; set; } = new List<string>();

        [DataMember(Order = 13)]
        public List<string> AllowedBrowserProcesses { get; set; } = new List<string>();

        [DataMember(Order = 14)]
        public List<string> ExcludedPipeNames { get; set; } = new List<string>();
    }

    [DataContract]
    public class WmiPersistenceRuleConfig : SysmonRuleBase
    {
        [DataMember(Order = 10)]
        public List<string> ExcludedFilterNames { get; set; } = new List<string>();

        [DataMember(Order = 11)]
        public List<string> ExcludedConsumerNames { get; set; } = new List<string>();
    }

    [DataContract]
    public class DnsQueryRuleConfig : SysmonRuleBase
    {
        [DataMember(Order = 10)]
        public List<string> LolBinProcesses { get; set; } = new List<string>();

        [DataMember(Order = 11)]
        public List<string> SuspiciousDomains { get; set; } = new List<string>();

        [DataMember(Order = 12)]
        public bool EnableTunnelingDetection { get; set; } = true;

        [DataMember(Order = 13)]
        public int MinQueryLengthForTunneling { get; set; } = 110;

        [DataMember(Order = 14)]
        public int MinSubdomainLabelLengthForEntropy { get; set; } = 28;

        [DataMember(Order = 15)]
        public double MinSubdomainEntropy { get; set; } = 4.1;

        [DataMember(Order = 16)]
        public List<string> AllowedDomains { get; set; } = new List<string>();

        [DataMember(Order = 17)]
        public List<string> AllowedQueryPrefixes { get; set; } = new List<string>();
    }

    [DataContract]
    public class FileDeletionRuleConfig : SysmonRuleBase
    {
        [DataMember(Order = 10)]
        public List<string> WatchedPathPatterns { get; set; } = new List<string>();

        [DataMember(Order = 11)]
        public List<string> WatchedExtensions { get; set; } = new List<string>();
    }

    [DataContract]
    public class ProcessTamperingRuleConfig : SysmonRuleBase
    {
    }

    [DataContract]
    public class ExecutableDropOrBlockRuleConfig : SysmonRuleBase
    {
        [DataMember(Order = 10)]
        public bool AlwaysAlertOnBlockEvent27 { get; set; } = true;

        [DataMember(Order = 11)]
        public List<string> SuspiciousDropPaths { get; set; } = new List<string>();

        [DataMember(Order = 12)]
        public bool SuppressMicrosoftSignedSources { get; set; } = true;
    }

    [DataContract]
    public class FileShreddingRuleConfig : SysmonRuleBase
    {
    }

    [DataContract]
    public class SysmonTuningConfig
    {
        [DataMember(Order = 1)]
        public int ConfigVersion { get; set; } = 2;

        [DataMember(Order = 2)]
        public bool MasterEnabled { get; set; } = true;

        [DataMember(Order = 3)]
        public string Profile { get; set; } = "Balanced";

        [DataMember(Order = 4)]
        public bool AutoReloadConfig { get; set; } = true;

        [DataMember(Order = 5)]
        public bool WarnOnSysmonConfigGapsAtStartup { get; set; } = true;

        [DataMember(Order = 6)]
        public int DefaultCooldownSeconds { get; set; } = 60;

        [DataMember(Order = 7)]
        public List<string> GlobalExcludedProcesses { get; set; } = new List<string>();

        [DataMember(Order = 8)]
        public List<string> GlobalExcludedUsers { get; set; } = new List<string>();

        [DataMember(Order = 10)]
        public ProcessCreationRuleConfig ProcessCreation { get; set; }

        [DataMember(Order = 11)]
        public TimestompingRuleConfig Timestomping { get; set; }

        [DataMember(Order = 12)]
        public NetworkConnectRuleConfig SuspiciousNetworkConnect { get; set; }

        [DataMember(Order = 13)]
        public SysmonTamperingRuleConfig SysmonTampering { get; set; }

        [DataMember(Order = 14)]
        public VulnerableDriverLoadRuleConfig VulnerableDriverLoad { get; set; }

        [DataMember(Order = 15)]
        public DllSideloadingRuleConfig DllSideloading { get; set; }

        [DataMember(Order = 16)]
        public UnmanagedDotNetRuleConfig UnmanagedDotNetLoad { get; set; }

        [DataMember(Order = 17)]
        public RemoteThreadInjectionRuleConfig RemoteThreadInjection { get; set; }

        [DataMember(Order = 18)]
        public RawDiskReadRuleConfig RawDiskRead { get; set; }

        [DataMember(Order = 19)]
        public LsassMemoryAccessRuleConfig LsassMemoryAccess { get; set; }

        [DataMember(Order = 20)]
        public RegistryPersistenceRuleConfig RegistryPersistence { get; set; }

        [DataMember(Order = 21)]
        public AlternateDataStreamsRuleConfig AlternateDataStreams { get; set; }

        [DataMember(Order = 22)]
        public NamedPipeRuleConfig SuspiciousNamedPipes { get; set; }

        [DataMember(Order = 23)]
        public WmiPersistenceRuleConfig WmiPersistence { get; set; }

        [DataMember(Order = 24)]
        public DnsQueryRuleConfig SuspiciousDnsQuery { get; set; }

        [DataMember(Order = 25)]
        public FileDeletionRuleConfig SuspiciousFileDeletion { get; set; }

        [DataMember(Order = 26)]
        public ProcessTamperingRuleConfig ProcessTampering { get; set; }

        [DataMember(Order = 27)]
        public ExecutableDropOrBlockRuleConfig ExecutableDropOrBlock { get; set; }

        [DataMember(Order = 28)]
        public FileShreddingRuleConfig FileShreddingBlocked { get; set; }

        public static SysmonTuningConfig CreateDefault(string profile = "Balanced")
        {
            SysmonTuningConfig cfg = new SysmonTuningConfig
            {
                ConfigVersion = 2,
                MasterEnabled = true,
                Profile = "Balanced",
                AutoReloadConfig = true,
                WarnOnSysmonConfigGapsAtStartup = true,
                DefaultCooldownSeconds = 60,
                GlobalExcludedProcesses = new List<string>
                {
                    "PSP_Console.exe",
                    "PSP_Notifier.exe",
                    "MsMpEng.exe",
                    "MpCmdRun.exe",
                    "NisSrv.exe"
                },
                GlobalExcludedUsers = new List<string>(),

                ProcessCreation = new ProcessCreationRuleConfig
                {
                    Enabled = true,
                    Severity = "High",
                    CooldownSeconds = 30,
                    Notes = "Sysmon Event ID 1: High-confidence LOLBin attack command lines, Office/WebServer->shell chains, and abnormal staging paths.",
                    SuspiciousIndicators = new List<string>
                    {
                        "-enc ", "-encodedcommand", "frombase64string", "downloadstring", "downloadfile",
                        "net.webclient", "invoke-expression", "iex(", "iex ", "mimikatz", "sekurlsa",
                        "lsadump", "vssadmin delete shadows", "shadowcopy delete",
                        "recoveryenabled no", "bootstatuspolicy ignoreallfailures",
                        "certutil -urlcache", "bitsadmin /transfer", "reg save hklm\\sam",
                        "reg save hklm\\system", "reg save hklm\\security", "ntds.dit", "amsiutils",
                        "amsiinitfailed", "comsvcs.dll", "minidump",
                        "wbadmin delete catalog", "wmic shadowcopy delete", "wevtutil cl"
                    },
                    SuspiciousParentChildChains = new List<string>
                    {
                        "winword.exe->cmd.exe",
                        "winword.exe->powershell.exe",
                        "winword.exe->pwsh.exe",
                        "winword.exe->wscript.exe",
                        "winword.exe->cscript.exe",
                        "winword.exe->mshta.exe",
                        "excel.exe->cmd.exe",
                        "excel.exe->powershell.exe",
                        "excel.exe->pwsh.exe",
                        "excel.exe->wscript.exe",
                        "excel.exe->mshta.exe",
                        "powerpnt.exe->cmd.exe",
                        "powerpnt.exe->powershell.exe",
                        "outlook.exe->cmd.exe",
                        "outlook.exe->powershell.exe",
                        "w3wp.exe->cmd.exe",
                        "w3wp.exe->powershell.exe",
                        "w3wp.exe->whoami.exe",
                        "w3wp.exe->net.exe",
                        "sqlservr.exe->cmd.exe",
                        "sqlservr.exe->powershell.exe",
                        "mshta.exe->powershell.exe",
                        "mshta.exe->cmd.exe",
                        "svchost.exe->whoami.exe"
                    },
                    AlertOnSuspiciousPaths = true,
                    SuspiciousImagePaths = new List<string>
                    {
                        @"\Users\Public\",
                        @"\PerfLogs\",
                        @"\$Recycle.Bin\",
                        @"\Windows\Tasks\"
                    },
                    SuppressMicrosoftSignedForPathAlerts = true,
                    ExcludedProcesses = new List<string>()
                },

                Timestomping = new TimestompingRuleConfig
                {
                    Enabled = true,
                    Severity = "High",
                    CooldownSeconds = 120,
                    Notes = "Sysmon Event ID 2: High-confidence timestomping detection scoped to sensitive OS/Startup/Public paths by default.",
                    MinTimeDeltaHours = 168.0,
                    TargetExtensions = new List<string>
                    {
                        ".exe", ".dll", ".sys", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".scr", ".com", ".msi", ".hta"
                    },
                    OnlyAlertOnSensitivePaths = true,
                    SensitiveTargetPaths = new List<string>
                    {
                        @"\Windows\System32\",
                        @"\Windows\SysWOW64\",
                        @"\Windows\Tasks\",
                        @"\Start Menu\Programs\Startup\",
                        @"\Users\Public\"
                    },
                    ExcludedPaths = new List<string>
                    {
                        @"\AppData\Local\Temp\",
                        @"\Windows\SoftwareDistribution\",
                        @"\Windows\Installer\",
                        @"\Windows\WinSxS\",
                        @"\.git\"
                    },
                    SuppressMicrosoftSignedSources = true,
                    ExcludedProcesses = new List<string>
                    {
                        "msiexec.exe",
                        "TiWorker.exe",
                        "TrustedInstaller.exe",
                        "OneDrive.exe",
                        "Dropbox.exe",
                        "GoogleDriveFS.exe",
                        "chrome.exe",
                        "msedge.exe",
                        "firefox.exe",
                        "7z.exe",
                        "7zG.exe",
                        "WinRAR.exe",
                        "git.exe",
                        "tar.exe",
                        "robocopy.exe",
                        "xcopy.exe",
                        "explorer.exe",
                        "steam.exe",
                        "EpicGamesLauncher.exe"
                    }
                },

                SuspiciousNetworkConnect = new NetworkConnectRuleConfig
                {
                    Enabled = true,
                    Severity = "High",
                    CooldownSeconds = 60,
                    Notes = "Sysmon Event ID 3: Outbound external connections from LOLBins or binaries that should not reach the internet.",
                    MonitoredProcesses = new List<string>
                    {
                        "notepad.exe",
                        "calc.exe",
                        "whoami.exe",
                        "certutil.exe",
                        "mshta.exe",
                        "regsvr32.exe",
                        "rundll32.exe",
                        "wscript.exe",
                        "cscript.exe",
                        "bitsadmin.exe",
                        "installutil.exe",
                        "cmstp.exe",
                        "hh.exe"
                    },
                    IgnorePrivateIps = true,
                    ExcludedDestinationIps = new List<string>
                    {
                        "127.0.0.1",
                        "::1"
                    },
                    ExcludedDestinationHostnames = new List<string>
                    {
                        "microsoft.com",
                        "windowsupdate.com",
                        "digicert.com",
                        "verisign.com",
                        "sectigo.com",
                        "entrust.net",
                        "globalsign.com",
                        "letsencrypt.org",
                        "pki.goog"
                    },
                    ExcludedDestinationPorts = new List<int>(),
                    ExcludedProcesses = new List<string>()
                },

                SysmonTampering = new SysmonTamperingRuleConfig
                {
                    Enabled = true,
                    Severity = "Critical",
                    CooldownSeconds = 10,
                    Notes = "Sysmon Event IDs 4 & 16: Alerts when Sysmon service stops or Sysmon configuration is modified.",
                    AlertOnServiceStateChange = true,
                    AlertOnlyOnServiceStop = true,
                    AlertOnConfigChange = true,
                    ExcludedProcesses = new List<string>()
                },

                VulnerableDriverLoad = new VulnerableDriverLoadRuleConfig
                {
                    Enabled = true,
                    Severity = "Critical",
                    CooldownSeconds = 60,
                    Notes = "Sysmon Event ID 6: Detects BYOVD (Bring Your Own Vulnerable Driver), unsigned drivers, or drivers from user paths.",
                    AlertOnUnsignedDrivers = true,
                    AlertOnInvalidSignatureStatus = true,
                    SuspiciousDriverPaths = new List<string>
                    {
                        @"\Users\",
                        @"\Temp\",
                        @"\AppData\",
                        @"\Downloads\",
                        @"\Public\"
                    },
                    VulnerableDriverNames = new List<string>
                    {
                        "RTCore64.sys",
                        "RTCore32.sys",
                        "DBUtil_2_3.sys",
                        "DBUtilDrv2.sys",
                        "iqvw64e.sys",
                        "gdrv.sys",
                        "AsUpIO64.sys",
                        "AsIO64.sys",
                        "AsIO32.sys",
                        "mhyprot2.sys",
                        "TrueSight.sys",
                        "zam64.sys",
                        "zamguard64.sys",
                        "procexp152.sys",
                        "WinRing0x64.sys",
                        "WinRing0.sys",
                        "ene.sys",
                        "eneio64.sys",
                        "atillk64.sys",
                        "atszio64.sys",
                        "kprocesshacker.sys",
                        "viragt64.sys",
                        "amifldrv64.sys",
                        "cpuz141_x64.sys",
                        "elrawdsk.sys",
                        "speedfan.sys"
                    },
                    VulnerableDriverHashes = new List<string>
                    {
                        // RTCore64.sys (MSI Afterburner BYOVD)
                        "01AA278B07B58DC46C84BD0B1B5C8E9EE4E62EA0BF7A695862444AF32E87F1FD",
                        // DBUtil_2_3.sys (Dell BIOS Utility BYOVD)
                        "0296E2CE999E67C76352613A718E11516FE1B0EFB3FFDB8D91AFC9A0B6C99D2B",
                        // gdrv.sys (Gigabyte BYOVD)
                        "31F4CFB4C71DA44120752721103A16512444C13C2AC2D857A7E6F13CB679B427"
                    },
                    ExcludedDrivers = new List<string>(),
                    ExcludedProcesses = new List<string>()
                },

                DllSideloading = new DllSideloadingRuleConfig
                {
                    Enabled = true,
                    Severity = "High",
                    CooldownSeconds = 60,
                    Notes = "Sysmon Event ID 7: Detects Windows/Microsoft-signed binaries loading unsigned DLLs from user-writable folders.",
                    RequireMicrosoftSignedHostProcess = true,
                    SuspiciousDllPaths = new List<string>
                    {
                        @"\AppData\",
                        @"\ProgramData\",
                        @"\Users\Public\",
                        @"\Temp\",
                        @"\Downloads\",
                        @"\Desktop\"
                    },
                    ExcludedDllNames = new List<string>(),
                    ExcludedProcesses = new List<string>
                    {
                        "explorer.exe",
                        "devenv.exe",
                        "Code.exe",
                        "dotnet.exe",
                        "MSBuild.exe"
                    }
                },

                UnmanagedDotNetLoad = new UnmanagedDotNetRuleConfig
                {
                    Enabled = true,
                    Severity = "High",
                    CooldownSeconds = 60,
                    Notes = "Sysmon Event ID 7: Detects native non-.NET binaries loading CLR/PowerShell assemblies (reflective .NET / execute-assembly).",
                    NativeNonDotNetProcesses = new List<string>
                    {
                        "rundll32.exe",
                        "notepad.exe",
                        "regsvr32.exe",
                        "mshta.exe",
                        "wscript.exe",
                        "cscript.exe",
                        "calc.exe",
                        "mspaint.exe",
                        "spoolsv.exe",
                        "lsass.exe",
                        "werfault.exe",
                        "wuauclt.exe"
                    },
                    DotNetIndicatorDlls = new List<string>
                    {
                        "clr.dll",
                        "mscoree.dll",
                        "clrjit.dll",
                        "System.Management.Automation.ni.dll",
                        "System.Management.Automation.dll"
                    },
                    ExcludedProcesses = new List<string>()
                },

                RemoteThreadInjection = new RemoteThreadInjectionRuleConfig
                {
                    Enabled = true,
                    Severity = "Critical",
                    CooldownSeconds = 30,
                    Notes = "Sysmon Event ID 8: Detects CreateRemoteThread process injection into high-value OS targets (zero overlay/debugger noise).",
                    AlertOnlyOnHighPriorityTargets = true,
                    SuppressMicrosoftSignedSources = true,
                    HighPriorityTargets = new List<string>
                    {
                        "lsass.exe",
                        "winlogon.exe",
                        "csrss.exe",
                        "explorer.exe",
                        "svchost.exe",
                        "services.exe",
                        "spoolsv.exe",
                        "smss.exe",
                        "wininit.exe"
                    },
                    ExcludedProcesses = new List<string>
                    {
                        "csrss.exe",
                        "wininit.exe",
                        "winlogon.exe",
                        "services.exe",
                        "lsass.exe",
                        "svchost.exe",
                        "Sysmon64.exe",
                        "Sysmon.exe",
                        "WerFault.exe"
                    },
                    ExcludedTargetProcesses = new List<string>()
                },

                RawDiskRead = new RawDiskReadRuleConfig
                {
                    Enabled = true,
                    Severity = "Critical",
                    CooldownSeconds = 60,
                    Notes = "Sysmon Event ID 9: Detects direct raw disk reads used to steal locked NTDS.dit, SAM, or SYSTEM hives.",
                    TargetDevicePatterns = new List<string>
                    {
                        @"\Device\Harddisk",
                        @"\\.\PhysicalDrive",
                        @"\\.\C:"
                    },
                    SuppressMicrosoftSignedSources = true,
                    ExcludedProcesses = new List<string>
                    {
                        "System",
                        "svchost.exe",
                        "SearchIndexer.exe",
                        "vssvc.exe",
                        "defrag.exe",
                        "chkdsk.exe",
                        "vds.exe",
                        "taskhostw.exe",
                        "TiWorker.exe",
                        "smss.exe",
                        "csrss.exe",
                        "services.exe",
                        "lsass.exe",
                        "smartscreen.exe",
                        "CompatTelRunner.exe",
                        "WmiPrvSE.exe",
                        "smartctl.exe",
                        "CrystalDiskInfo*.exe"
                    }
                },

                LsassMemoryAccess = new LsassMemoryAccessRuleConfig
                {
                    Enabled = true,
                    Severity = "Critical",
                    CooldownSeconds = 30,
                    Notes = "Sysmon Event ID 10: Detects credential dumping via VM_READ access masks or MiniDump CallTrace against lsass.exe.",
                    TargetImages = new List<string>
                    {
                        @"\lsass.exe"
                    },
                    SensitiveAccessMasks = new List<string>
                    {
                        "0x1010",
                        "0x1410",
                        "0x1438",
                        "0x143a",
                        "0x1038",
                        "0x147a",
                        "0x1F0FFF",
                        "0x1FFFFF",
                        "0x0010"
                    },
                    CheckVmReadBitmask = true,
                    HighConfidenceCallTraceMarkers = new List<string>
                    {
                        "dbghelp.dll",
                        "dbgcore.dll",
                        "comsvcs.dll"
                    },
                    SecondaryCallTraceMarkers = new List<string>
                    {
                        "UNKNOWN"
                    },
                    SuppressMicrosoftSignedSources = true,
                    ExcludedProcesses = new List<string>
                    {
                        "csrss.exe",
                        "wininit.exe",
                        "winlogon.exe",
                        "services.exe",
                        "svchost.exe",
                        "WmiPrvSE.exe",
                        "lsass.exe",
                        "Sysmon64.exe",
                        "Sysmon.exe",
                        "Taskmgr.exe",
                        "WerFault.exe",
                        "lsm.exe"
                    }
                },

                RegistryPersistence = new RegistryPersistenceRuleConfig
                {
                    Enabled = true,
                    Severity = "High",
                    CooldownSeconds = 60,
                    Notes = "Sysmon Event IDs 12-14: Always alerts on IFEO/Winlogon/AppInit/Defender/AMSI/WDigest tampering; scopes Run/CLSID to suspicious payloads.",
                    WatchedRegistryPatterns = new List<string>
                    {
                        @"\Winlogon\Shell",
                        @"\Winlogon\Userinit",
                        @"\Winlogon\Notify\",
                        @"\Windows\AppInit_DLLs",
                        @"\Windows\LoadAppInit_DLLs",
                        @"\Image File Execution Options\*\Debugger",
                        @"\SilentProcessExit\",
                        @"\Windows Defender\Exclusions\",
                        @"\Windows Defender\DisableAntiSpyware",
                        @"\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring",
                        @"\Microsoft\AMSI\AmsiEnable",
                        @"\SecurityProviders\WDigest\UseLogonCredential",
                        @"\Policies\System\LocalAccountTokenFilterPolicy",
                        @"\Control\Lsa\Security Packages",
                        @"\Control\Lsa\Notification Packages",
                        @"\Control\SafeBoot\"
                    },
                    RequireSuspiciousDetailsForValueScopedKeys = true,
                    ValueScopedRegistryPatterns = new List<string>
                    {
                        @"\CurrentVersion\Run\",
                        @"\CurrentVersion\RunOnce\",
                        @"\CurrentVersion\RunServices\",
                        @"\Software\Classes\CLSID\"
                    },
                    SuspiciousValueIndicators = new List<string>
                    {
                        "powershell",
                        "pwsh",
                        "cmd.exe",
                        "wscript",
                        "cscript",
                        "mshta",
                        "rundll32",
                        "regsvr32",
                        "certutil",
                        "bitsadmin",
                        @"\Users\Public\",
                        @"\Temp\",
                        @"\PerfLogs\",
                        @"\$Recycle.Bin\",
                        ".vbs",
                        ".js",
                        ".jse",
                        ".hta",
                        ".bat",
                        ".ps1",
                        "-enc ",
                        "frombase64string"
                    },
                    ExcludedTargetPatterns = new List<string>
                    {
                        @"\Image File Execution Options\*\PerfOptions",
                        @"\Software\Classes\CLSID\*\TreatAs"
                    },
                    ExcludedProcesses = new List<string>
                    {
                        "TiWorker.exe",
                        "TrustedInstaller.exe",
                        "msiexec.exe",
                        "poqexec.exe",
                        "System",
                        "services.exe"
                    }
                },

                AlternateDataStreams = new AlternateDataStreamsRuleConfig
                {
                    Enabled = true,
                    Severity = "High",
                    CooldownSeconds = 60,
                    Notes = "Sysmon Event ID 15: Detects hidden NTFS Alternate Data Streams (ADS) and risky executable downloads from suspicious URLs.",
                    AlertOnNonZoneIdentifierStreams = true,
                    AlertOnSuspiciousZoneIdentifierDownloads = true,
                    RequireRiskyExtensionForZoneIdentifier = true,
                    SuspiciousDownloadExtensions = new List<string>
                    {
                        ".exe", ".dll", ".msi", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".iso", ".img", ".lnk", ".scr"
                    },
                    SuspiciousUrlIndicators = new List<string>
                    {
                        "pastebin.com",
                        "raw.githubusercontent.com",
                        "discord.com/attachments",
                        "cdn.discordapp.com",
                        "transfer.sh",
                        "ngrok",
                        "trycloudflare.com",
                        "anonfiles",
                        "paste.ee"
                    },
                    ExcludedStreamNames = new List<string>
                    {
                        ":Zone.Identifier",
                        ":SmartScreen",
                        ":$DATA",
                        ":AFP_AfpInfo",
                        ":com.dropbox.attributes",
                        ":favicon",
                        ":encryptable",
                        ":OECustomProperty",
                        ":SummaryInformation"
                    },
                    ExcludedProcesses = new List<string>()
                },

                SuspiciousNamedPipes = new NamedPipeRuleConfig
                {
                    Enabled = true,
                    Severity = "Critical",
                    CooldownSeconds = 30,
                    Notes = "Sysmon Event IDs 17 & 18: Detects C2 framework named pipes (Cobalt Strike, Sliver, PsExec) and System32 mojo pipe spoofing.",
                    SuspiciousPipePatterns = new List<string>
                    {
                        @"\msagent_",
                        @"\MSSE-",
                        @"\postex_",
                        @"\status_",
                        @"\PSEXESVC",
                        @"\paexec",
                        @"\csexec",
                        @"\remcom",
                        @"\winexesvc",
                        @"\lsadump",
                        @"\cachedump",
                        @"\wceservicepipe",
                        @"\sliver",
                        @"\cobalt",
                        @"\meterpreter",
                        @"\jaccdpqnvbrhezly",
                        @"\gruntsvc",
                        @"\DserNamePipe",
                        @"\ahexec"
                    },
                    OnlyAlertBrowserPipesFromSystemBinaries = true,
                    BrowserOnlyPipePatterns = new List<string>
                    {
                        @"\mojo."
                    },
                    AllowedBrowserProcesses = new List<string>
                    {
                        "chrome.exe",
                        "msedge.exe",
                        "firefox.exe",
                        "brave.exe",
                        "vivaldi.exe",
                        "opera.exe",
                        "helium.exe",
                        "msedgewebview2.exe",
                        "Teams.exe",
                        "ms-teams.exe",
                        "Code.exe",
                        "Discord.exe",
                        "Slack.exe",
                        "Spotify.exe",
                        "electron.exe"
                    },
                    ExcludedPipeNames = new List<string>(),
                    ExcludedProcesses = new List<string>()
                },

                WmiPersistence = new WmiPersistenceRuleConfig
                {
                    Enabled = true,
                    Severity = "Critical",
                    CooldownSeconds = 10,
                    Notes = "Sysmon Event IDs 19, 20, 21: High-fidelity alert on fileless WMI Event Subscription persistence.",
                    ExcludedFilterNames = new List<string>
                    {
                        "SCM Event Log Filter",
                        "BVTFilter"
                    },
                    ExcludedConsumerNames = new List<string>
                    {
                        "SCM Event Log Consumer",
                        "BVTConsumer"
                    },
                    ExcludedProcesses = new List<string>()
                },

                SuspiciousDnsQuery = new DnsQueryRuleConfig
                {
                    Enabled = true,
                    Severity = "High",
                    CooldownSeconds = 60,
                    Notes = "Sysmon Event ID 22: Detects high-signal LOLBin DNS lookups, C2/paste/OAST domains, and extreme DNS tunneling queries.",
                    LolBinProcesses = new List<string>
                    {
                        "certutil.exe",
                        "mshta.exe",
                        "regsvr32.exe",
                        "wscript.exe",
                        "cscript.exe",
                        "rundll32.exe",
                        "bitsadmin.exe",
                        "cmstp.exe",
                        "hh.exe"
                    },
                    SuspiciousDomains = new List<string>
                    {
                        "pastebin.com",
                        "paste.ee",
                        "hastebin.com",
                        "transfer.sh",
                        "anonfiles.com",
                        "ngrok.io",
                        "ngrok-free.app",
                        "trycloudflare.com",
                        "interact.sh",
                        "oastify.com",
                        "burpcollaborator.net",
                        "webhook.site"
                    },
                    EnableTunnelingDetection = true,
                    MinQueryLengthForTunneling = 110,
                    MinSubdomainLabelLengthForEntropy = 28,
                    MinSubdomainEntropy = 4.1,
                    AllowedQueryPrefixes = new List<string>
                    {
                        "ocsp.",
                        "crl.",
                        "aia.",
                        "_ldap.",
                        "_kerberos.",
                        "_gc."
                    },
                    AllowedDomains = new List<string>
                    {
                        "microsoft.com",
                        "windows.com",
                        "windowsupdate.com",
                        "live.com",
                        "office.com",
                        "office365.com",
                        "msftncsi.com",
                        "msedge.net",
                        "bing.com",
                        "googleapis.com",
                        "google.com",
                        "gstatic.com",
                        "amazonaws.com",
                        "cloudfront.net",
                        "akamaiedge.net",
                        "akamaihd.net",
                        "akadns.net",
                        "edgesuite.net",
                        "edgekey.net",
                        "fastly.net",
                        "cloudflare.com",
                        "azure.com",
                        "azureedge.net",
                        "apple.com",
                        "icloud.com",
                        "apple-dns.net",
                        "github.com",
                        "githubusercontent.com",
                        "slack.com",
                        "zoom.us",
                        "spotify.com",
                        "steamstatic.com",
                        "steampowered.com",
                        "nvidia.com",
                        "mozilla.org",
                        "mozilla.com",
                        "docker.io",
                        "npmjs.org",
                        "nuget.org",
                        "digicert.com",
                        "verisign.com",
                        "sectigo.com",
                        "letsencrypt.org",
                        "in-addr.arpa",
                        "ip6.arpa",
                        "local",
                        "localdomain",
                        "home.arpa"
                    },
                    ExcludedProcesses = new List<string>()
                },

                SuspiciousFileDeletion = new FileDeletionRuleConfig
                {
                    Enabled = true,
                    Severity = "High",
                    CooldownSeconds = 60,
                    Notes = "Sysmon Event IDs 23 & 26: High-confidence anti-forensics deletion of Event Logs (.evtx), Prefetch (.pf), or Public staging artifacts.",
                    WatchedPathPatterns = new List<string>
                    {
                        @"\Windows\Prefetch\",
                        @"\Windows\System32\winevt\Logs\",
                        @"\Users\Public\"
                    },
                    WatchedExtensions = new List<string>
                    {
                        ".evtx", ".pf", ".dmp", ".ps1", ".bat", ".vbs", ".exe", ".dll"
                    },
                    ExcludedProcesses = new List<string>
                    {
                        "TiWorker.exe",
                        "TrustedInstaller.exe",
                        "msiexec.exe",
                        "svchost.exe",
                        "SearchIndexer.exe",
                        "explorer.exe",
                        "devenv.exe",
                        "MSBuild.exe"
                    }
                },

                ProcessTampering = new ProcessTamperingRuleConfig
                {
                    Enabled = true,
                    Severity = "Critical",
                    CooldownSeconds = 10,
                    Notes = "Sysmon Event ID 25: High-fidelity alert on process hollowing or herpaderping.",
                    ExcludedProcesses = new List<string>()
                },

                ExecutableDropOrBlock = new ExecutableDropOrBlockRuleConfig
                {
                    Enabled = true,
                    Severity = "High",
                    CooldownSeconds = 60,
                    Notes = "Sysmon Event IDs 27 & 29: Alerts on blocked PEs or executables dropped into abnormal staging/webroot/Startup folders.",
                    AlwaysAlertOnBlockEvent27 = true,
                    SuspiciousDropPaths = new List<string>
                    {
                        @"\inetpub\wwwroot\",
                        @"\Users\Public\",
                        @"\Windows\Tasks\",
                        @"\$Recycle.Bin\",
                        @"\PerfLogs\",
                        @"\Start Menu\Programs\Startup\"
                    },
                    SuppressMicrosoftSignedSources = true,
                    ExcludedProcesses = new List<string>
                    {
                        "msiexec.exe",
                        "TiWorker.exe",
                        "TrustedInstaller.exe",
                        "wuauclt.exe",
                        "UsoClient.exe",
                        "setup.exe",
                        "devenv.exe",
                        "MSBuild.exe",
                        "csc.exe",
                        "dotnet.exe",
                        "nuget.exe"
                    }
                },

                FileShreddingBlocked = new FileShreddingRuleConfig
                {
                    Enabled = true,
                    Severity = "Critical",
                    CooldownSeconds = 10,
                    Notes = "Sysmon Event ID 28: Alerts when Sysmon blocks file shredding / wiper behavior.",
                    ExcludedProcesses = new List<string>()
                }
            };

            cfg.ApplyProfilePreset(profile);
            return cfg;
        }

        public void EnsureDefaultsPopulated()
        {
            SysmonTuningConfig defaults = CreateDefault("Balanced");

            if (GlobalExcludedProcesses == null) GlobalExcludedProcesses = defaults.GlobalExcludedProcesses;
            if (GlobalExcludedUsers == null) GlobalExcludedUsers = defaults.GlobalExcludedUsers;

            if (ProcessCreation == null) ProcessCreation = defaults.ProcessCreation;
            if (Timestomping == null) Timestomping = defaults.Timestomping;
            if (SuspiciousNetworkConnect == null) SuspiciousNetworkConnect = defaults.SuspiciousNetworkConnect;
            if (SysmonTampering == null) SysmonTampering = defaults.SysmonTampering;
            if (VulnerableDriverLoad == null) VulnerableDriverLoad = defaults.VulnerableDriverLoad;
            if (DllSideloading == null) DllSideloading = defaults.DllSideloading;
            if (UnmanagedDotNetLoad == null) UnmanagedDotNetLoad = defaults.UnmanagedDotNetLoad;
            if (RemoteThreadInjection == null) RemoteThreadInjection = defaults.RemoteThreadInjection;
            if (RawDiskRead == null) RawDiskRead = defaults.RawDiskRead;
            if (LsassMemoryAccess == null) LsassMemoryAccess = defaults.LsassMemoryAccess;
            if (RegistryPersistence == null) RegistryPersistence = defaults.RegistryPersistence;
            if (AlternateDataStreams == null) AlternateDataStreams = defaults.AlternateDataStreams;
            if (SuspiciousNamedPipes == null) SuspiciousNamedPipes = defaults.SuspiciousNamedPipes;
            if (WmiPersistence == null) WmiPersistence = defaults.WmiPersistence;
            if (SuspiciousDnsQuery == null) SuspiciousDnsQuery = defaults.SuspiciousDnsQuery;
            if (SuspiciousFileDeletion == null) SuspiciousFileDeletion = defaults.SuspiciousFileDeletion;
            if (ProcessTampering == null) ProcessTampering = defaults.ProcessTampering;
            if (ExecutableDropOrBlock == null) ExecutableDropOrBlock = defaults.ExecutableDropOrBlock;
            if (FileShreddingBlocked == null) FileShreddingBlocked = defaults.FileShreddingBlocked;

            if (Timestomping.SensitiveTargetPaths == null) Timestomping.SensitiveTargetPaths = defaults.Timestomping.SensitiveTargetPaths;
            if (SuspiciousNetworkConnect.ExcludedDestinationHostnames == null) SuspiciousNetworkConnect.ExcludedDestinationHostnames = defaults.SuspiciousNetworkConnect.ExcludedDestinationHostnames;
            if (LsassMemoryAccess.HighConfidenceCallTraceMarkers == null) LsassMemoryAccess.HighConfidenceCallTraceMarkers = defaults.LsassMemoryAccess.HighConfidenceCallTraceMarkers;
            if (LsassMemoryAccess.SecondaryCallTraceMarkers == null) LsassMemoryAccess.SecondaryCallTraceMarkers = defaults.LsassMemoryAccess.SecondaryCallTraceMarkers;
            if (RegistryPersistence.ValueScopedRegistryPatterns == null) RegistryPersistence.ValueScopedRegistryPatterns = defaults.RegistryPersistence.ValueScopedRegistryPatterns;
            if (RegistryPersistence.SuspiciousValueIndicators == null) RegistryPersistence.SuspiciousValueIndicators = defaults.RegistryPersistence.SuspiciousValueIndicators;
            if (SuspiciousDnsQuery.AllowedQueryPrefixes == null) SuspiciousDnsQuery.AllowedQueryPrefixes = defaults.SuspiciousDnsQuery.AllowedQueryPrefixes;

            EnsureRuleLists(ProcessCreation);
            EnsureRuleLists(Timestomping);
            EnsureRuleLists(SuspiciousNetworkConnect);
            EnsureRuleLists(SysmonTampering);
            EnsureRuleLists(VulnerableDriverLoad);
            EnsureRuleLists(DllSideloading);
            EnsureRuleLists(UnmanagedDotNetLoad);
            EnsureRuleLists(RemoteThreadInjection);
            EnsureRuleLists(RawDiskRead);
            EnsureRuleLists(LsassMemoryAccess);
            EnsureRuleLists(RegistryPersistence);
            EnsureRuleLists(AlternateDataStreams);
            EnsureRuleLists(SuspiciousNamedPipes);
            EnsureRuleLists(WmiPersistence);
            EnsureRuleLists(SuspiciousDnsQuery);
            EnsureRuleLists(SuspiciousFileDeletion);
            EnsureRuleLists(ProcessTampering);
            EnsureRuleLists(ExecutableDropOrBlock);
            EnsureRuleLists(FileShreddingBlocked);
        }

        private static void EnsureRuleLists(SysmonRuleBase rule)
        {
            if (rule != null && rule.ExcludedProcesses == null)
            {
                rule.ExcludedProcesses = new List<string>();
            }
        }

        /// <summary>
        /// Applies a named tuning profile ("Balanced", "Strict", or "Minimal") to adjust rule toggles and thresholds
        /// without wiping out user-added exclusions.
        /// </summary>
        public bool ApplyProfilePreset(string profileName)
        {
            if (string.IsNullOrWhiteSpace(profileName))
            {
                return false;
            }

            string normalized = profileName.Trim();
            if (normalized.Equals("Balanced", StringComparison.OrdinalIgnoreCase))
            {
                Profile = "Balanced";
                DefaultCooldownSeconds = 60;

                ProcessCreation.Enabled = true;
                ProcessCreation.AlertOnSuspiciousPaths = true;
                ProcessCreation.SuppressMicrosoftSignedForPathAlerts = true;

                Timestomping.Enabled = true;
                Timestomping.MinTimeDeltaHours = 168.0;
                Timestomping.OnlyAlertOnSensitivePaths = true;
                Timestomping.SuppressMicrosoftSignedSources = true;

                SuspiciousNetworkConnect.Enabled = true;
                SuspiciousNetworkConnect.IgnorePrivateIps = true;

                SysmonTampering.Enabled = true;
                SysmonTampering.AlertOnlyOnServiceStop = true;

                VulnerableDriverLoad.Enabled = true;
                DllSideloading.Enabled = true;
                DllSideloading.RequireMicrosoftSignedHostProcess = true;
                UnmanagedDotNetLoad.Enabled = true;

                RemoteThreadInjection.Enabled = true;
                RemoteThreadInjection.AlertOnlyOnHighPriorityTargets = true;
                RemoteThreadInjection.SuppressMicrosoftSignedSources = true;

                RawDiskRead.Enabled = true;
                RawDiskRead.SuppressMicrosoftSignedSources = true;

                LsassMemoryAccess.Enabled = true;
                LsassMemoryAccess.SuppressMicrosoftSignedSources = true;

                RegistryPersistence.Enabled = true;
                RegistryPersistence.RequireSuspiciousDetailsForValueScopedKeys = true;

                AlternateDataStreams.Enabled = true;
                AlternateDataStreams.AlertOnSuspiciousZoneIdentifierDownloads = true;
                AlternateDataStreams.RequireRiskyExtensionForZoneIdentifier = true;

                SuspiciousNamedPipes.Enabled = true;
                SuspiciousNamedPipes.OnlyAlertBrowserPipesFromSystemBinaries = true;

                WmiPersistence.Enabled = true;

                SuspiciousDnsQuery.Enabled = true;
                SuspiciousDnsQuery.EnableTunnelingDetection = true;
                SuspiciousDnsQuery.MinQueryLengthForTunneling = 110;
                SuspiciousDnsQuery.MinSubdomainLabelLengthForEntropy = 28;
                SuspiciousDnsQuery.MinSubdomainEntropy = 4.1;

                SuspiciousFileDeletion.Enabled = true;
                ProcessTampering.Enabled = true;

                ExecutableDropOrBlock.Enabled = true;
                ExecutableDropOrBlock.SuppressMicrosoftSignedSources = true;

                FileShreddingBlocked.Enabled = true;
                return true;
            }

            if (normalized.Equals("Strict", StringComparison.OrdinalIgnoreCase))
            {
                Profile = "Strict";
                DefaultCooldownSeconds = 15;

                ProcessCreation.Enabled = true;
                ProcessCreation.AlertOnSuspiciousPaths = true;
                ProcessCreation.SuppressMicrosoftSignedForPathAlerts = false;

                Timestomping.Enabled = true;
                Timestomping.MinTimeDeltaHours = 1.0;
                Timestomping.OnlyAlertOnSensitivePaths = false;
                Timestomping.SuppressMicrosoftSignedSources = false;

                SuspiciousNetworkConnect.Enabled = true;
                SuspiciousNetworkConnect.IgnorePrivateIps = false;

                SysmonTampering.Enabled = true;
                SysmonTampering.AlertOnlyOnServiceStop = false;

                VulnerableDriverLoad.Enabled = true;
                DllSideloading.Enabled = true;
                DllSideloading.RequireMicrosoftSignedHostProcess = false;
                UnmanagedDotNetLoad.Enabled = true;

                RemoteThreadInjection.Enabled = true;
                RemoteThreadInjection.AlertOnlyOnHighPriorityTargets = false;
                RemoteThreadInjection.SuppressMicrosoftSignedSources = false;

                RawDiskRead.Enabled = true;
                RawDiskRead.SuppressMicrosoftSignedSources = false;

                LsassMemoryAccess.Enabled = true;
                LsassMemoryAccess.SuppressMicrosoftSignedSources = false;

                RegistryPersistence.Enabled = true;
                RegistryPersistence.RequireSuspiciousDetailsForValueScopedKeys = false;

                AlternateDataStreams.Enabled = true;
                AlternateDataStreams.AlertOnSuspiciousZoneIdentifierDownloads = true;
                AlternateDataStreams.RequireRiskyExtensionForZoneIdentifier = false;

                SuspiciousNamedPipes.Enabled = true;
                SuspiciousNamedPipes.OnlyAlertBrowserPipesFromSystemBinaries = false;

                WmiPersistence.Enabled = true;

                SuspiciousDnsQuery.Enabled = true;
                SuspiciousDnsQuery.EnableTunnelingDetection = true;
                SuspiciousDnsQuery.MinQueryLengthForTunneling = 65;
                SuspiciousDnsQuery.MinSubdomainLabelLengthForEntropy = 20;
                SuspiciousDnsQuery.MinSubdomainEntropy = 3.8;

                SuspiciousFileDeletion.Enabled = true;
                ProcessTampering.Enabled = true;

                ExecutableDropOrBlock.Enabled = true;
                ExecutableDropOrBlock.SuppressMicrosoftSignedSources = false;

                FileShreddingBlocked.Enabled = true;
                return true;
            }

            if (normalized.Equals("Minimal", StringComparison.OrdinalIgnoreCase))
            {
                Profile = "Minimal";
                DefaultCooldownSeconds = 120;

                ProcessCreation.Enabled = true;
                ProcessCreation.AlertOnSuspiciousPaths = false;
                ProcessCreation.SuppressMicrosoftSignedForPathAlerts = true;

                Timestomping.Enabled = false;
                SuspiciousNetworkConnect.Enabled = false;

                SysmonTampering.Enabled = true;
                SysmonTampering.AlertOnlyOnServiceStop = true;

                VulnerableDriverLoad.Enabled = true;
                DllSideloading.Enabled = false;
                UnmanagedDotNetLoad.Enabled = true;

                RemoteThreadInjection.Enabled = true;
                RemoteThreadInjection.AlertOnlyOnHighPriorityTargets = true;
                RemoteThreadInjection.SuppressMicrosoftSignedSources = true;

                RawDiskRead.Enabled = true;
                RawDiskRead.SuppressMicrosoftSignedSources = true;

                LsassMemoryAccess.Enabled = true;
                LsassMemoryAccess.SuppressMicrosoftSignedSources = true;

                RegistryPersistence.Enabled = true;
                RegistryPersistence.RequireSuspiciousDetailsForValueScopedKeys = true;

                AlternateDataStreams.Enabled = true;
                AlternateDataStreams.AlertOnSuspiciousZoneIdentifierDownloads = false;

                SuspiciousNamedPipes.Enabled = true;
                SuspiciousNamedPipes.OnlyAlertBrowserPipesFromSystemBinaries = true;

                WmiPersistence.Enabled = true;

                SuspiciousDnsQuery.Enabled = false;
                SuspiciousFileDeletion.Enabled = false;
                ProcessTampering.Enabled = true;

                ExecutableDropOrBlock.Enabled = true;
                ExecutableDropOrBlock.SuppressMicrosoftSignedSources = true;

                FileShreddingBlocked.Enabled = true;
                return true;
            }

            return false;
        }

        public Dictionary<string, SysmonRuleBase> GetAllRulesByName()
        {
            return new Dictionary<string, SysmonRuleBase>(StringComparer.OrdinalIgnoreCase)
            {
                { SysmonRuleNames.ProcessCreation, ProcessCreation },
                { SysmonRuleNames.Timestomping, Timestomping },
                { SysmonRuleNames.SuspiciousNetworkConnect, SuspiciousNetworkConnect },
                { SysmonRuleNames.SysmonTampering, SysmonTampering },
                { SysmonRuleNames.VulnerableDriverLoad, VulnerableDriverLoad },
                { SysmonRuleNames.DllSideloading, DllSideloading },
                { SysmonRuleNames.UnmanagedDotNetLoad, UnmanagedDotNetLoad },
                { SysmonRuleNames.RemoteThreadInjection, RemoteThreadInjection },
                { SysmonRuleNames.RawDiskRead, RawDiskRead },
                { SysmonRuleNames.LsassMemoryAccess, LsassMemoryAccess },
                { SysmonRuleNames.RegistryPersistence, RegistryPersistence },
                { SysmonRuleNames.AlternateDataStreams, AlternateDataStreams },
                { SysmonRuleNames.SuspiciousNamedPipes, SuspiciousNamedPipes },
                { SysmonRuleNames.WmiPersistence, WmiPersistence },
                { SysmonRuleNames.SuspiciousDnsQuery, SuspiciousDnsQuery },
                { SysmonRuleNames.SuspiciousFileDeletion, SuspiciousFileDeletion },
                { SysmonRuleNames.ProcessTampering, ProcessTampering },
                { SysmonRuleNames.ExecutableDropOrBlock, ExecutableDropOrBlock },
                { SysmonRuleNames.FileShreddingBlocked, FileShreddingBlocked }
            };
        }
    }
}
