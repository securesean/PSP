using Microsoft.Win32;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.ServiceProcess;
using System.Text.RegularExpressions;

namespace PSP_Console
{
    public enum SysmonRuleCoverageStatus
    {
        Covered,
        CoveredCustomFilter,
        MissingInSysmon,
        DisabledInPsp,
        Unknown
    }

    public class SysmonRuleCoverageItem
    {
        public string RuleName { get; set; }
        public string EventIds { get; set; }
        public string SysmonEventTag { get; set; }
        public SysmonRuleCoverageStatus Status { get; set; }
        public string Detail { get; set; }
    }

    public class SysmonCoverageReport
    {
        public bool IsSysmonInstalled { get; set; }
        public bool IsSysmonRunning { get; set; }
        public string ServiceName { get; set; }
        public string InspectionMethod { get; set; }
        public string ActiveConfigSource { get; set; } // "PSP", "BareDefault", "CustomThirdParty", "NotInstalled", "Unknown"
        public string ActiveConfigFile { get; set; }
        public string SchemaVersion { get; set; }
        public bool MatchesPspGeneratedConfig { get; set; }
        public List<SysmonRuleCoverageItem> RuleResults { get; set; } = new List<SysmonRuleCoverageItem>();

        public int EnabledPspRulesCount
        {
            get
            {
                int c = 0;
                foreach (SysmonRuleCoverageItem item in RuleResults)
                {
                    if (item.Status != SysmonRuleCoverageStatus.DisabledInPsp) c++;
                }
                return c;
            }
        }

        public int CoveredCount
        {
            get
            {
                int c = 0;
                foreach (SysmonRuleCoverageItem item in RuleResults)
                {
                    if (item.Status == SysmonRuleCoverageStatus.Covered ||
                        item.Status == SysmonRuleCoverageStatus.CoveredCustomFilter)
                    {
                        c++;
                    }
                }
                return c;
            }
        }

        public int MissingCount
        {
            get
            {
                int c = 0;
                foreach (SysmonRuleCoverageItem item in RuleResults)
                {
                    if (item.Status == SysmonRuleCoverageStatus.MissingInSysmon) c++;
                }
                return c;
            }
        }

        public List<SysmonRuleCoverageItem> GetMissingRules()
        {
            List<SysmonRuleCoverageItem> list = new List<SysmonRuleCoverageItem>();
            foreach (SysmonRuleCoverageItem item in RuleResults)
            {
                if (item.Status == SysmonRuleCoverageStatus.MissingInSysmon)
                {
                    list.Add(item);
                }
            }
            return list;
        }
    }

    public static class SysmonConfigAuditor
    {
        private class ParsedTagRuleState
        {
            public bool HasExcludeBlock { get; set; }
            public bool HasNonEmptyIncludeBlock { get; set; }
            public bool HasEmptyIncludeBlock { get; set; }
            public bool HasPspRuleGroup { get; set; }
        }

        private class RuleMapping
        {
            public string RuleName;
            public string EventIds;
            public string SysmonTag;
            public bool AlwaysNative;
            public bool LoggedByBareDefault;
            public uint BareOptionBit; // 0x1 = NetworkConnect (-n), 0x2 = ImageLoad (-l)
        }

        private static readonly RuleMapping[] RuleMappings = new[]
        {
            new RuleMapping { RuleName = SysmonRuleNames.ProcessCreation, EventIds = "1", SysmonTag = "ProcessCreate", LoggedByBareDefault = true },
            new RuleMapping { RuleName = SysmonRuleNames.Timestomping, EventIds = "2", SysmonTag = "FileCreateTime" },
            new RuleMapping { RuleName = SysmonRuleNames.SuspiciousNetworkConnect, EventIds = "3", SysmonTag = "NetworkConnect", BareOptionBit = 0x1 },
            new RuleMapping { RuleName = SysmonRuleNames.SysmonTampering, EventIds = "4, 16", SysmonTag = "Native", AlwaysNative = true, LoggedByBareDefault = true },
            new RuleMapping { RuleName = SysmonRuleNames.VulnerableDriverLoad, EventIds = "6", SysmonTag = "DriverLoad", LoggedByBareDefault = true },
            new RuleMapping { RuleName = SysmonRuleNames.DllSideloading, EventIds = "7", SysmonTag = "ImageLoad", BareOptionBit = 0x2 },
            new RuleMapping { RuleName = SysmonRuleNames.UnmanagedDotNetLoad, EventIds = "7", SysmonTag = "ImageLoad", BareOptionBit = 0x2 },
            new RuleMapping { RuleName = SysmonRuleNames.RemoteThreadInjection, EventIds = "8", SysmonTag = "CreateRemoteThread" },
            new RuleMapping { RuleName = SysmonRuleNames.RawDiskRead, EventIds = "9", SysmonTag = "RawAccessRead", LoggedByBareDefault = true },
            new RuleMapping { RuleName = SysmonRuleNames.LsassMemoryAccess, EventIds = "10", SysmonTag = "ProcessAccess" },
            new RuleMapping { RuleName = SysmonRuleNames.RegistryPersistence, EventIds = "12, 13, 14", SysmonTag = "RegistryEvent" },
            new RuleMapping { RuleName = SysmonRuleNames.AlternateDataStreams, EventIds = "15", SysmonTag = "FileCreateStreamHash" },
            new RuleMapping { RuleName = SysmonRuleNames.SuspiciousNamedPipes, EventIds = "17, 18", SysmonTag = "PipeEvent" },
            new RuleMapping { RuleName = SysmonRuleNames.WmiPersistence, EventIds = "19, 20, 21", SysmonTag = "WmiEvent" },
            new RuleMapping { RuleName = SysmonRuleNames.SuspiciousDnsQuery, EventIds = "22", SysmonTag = "DnsQuery" },
            new RuleMapping { RuleName = SysmonRuleNames.SuspiciousFileDeletion, EventIds = "23, 26", SysmonTag = "FileDeleteDetected|FileDelete" },
            new RuleMapping { RuleName = SysmonRuleNames.ProcessTampering, EventIds = "25", SysmonTag = "ProcessTampering" },
            new RuleMapping { RuleName = SysmonRuleNames.ExecutableDropOrBlock, EventIds = "27, 29", SysmonTag = "FileExecutableDetected|FileBlockExecutable" },
            new RuleMapping { RuleName = SysmonRuleNames.FileShreddingBlocked, EventIds = "28", SysmonTag = "FileBlockShredding" }
        };

        /// <summary>
        /// Audits the live Sysmon installation and active rules against PSP's enabled detections.
        /// </summary>
        public static SysmonCoverageReport AuditLiveSystem(SysmonTuningConfig overrideConfig = null)
        {
            SysmonTuningConfig cfg = overrideConfig ?? SysmonRuleEngine.GetConfig();
            SysmonCoverageReport report = new SysmonCoverageReport();

            // 1. Check Sysmon service presence & status
            try
            {
                foreach (ServiceController sc in ServiceController.GetServices())
                {
                    if (sc.ServiceName.Equals("Sysmon", StringComparison.OrdinalIgnoreCase) ||
                        sc.ServiceName.Equals("Sysmon64", StringComparison.OrdinalIgnoreCase))
                    {
                        report.IsSysmonInstalled = true;
                        report.ServiceName = sc.ServiceName;
                        report.IsSysmonRunning = sc.Status == ServiceControllerStatus.Running;
                        break;
                    }
                }
            }
            catch
            {
            }

            if (!report.IsSysmonInstalled)
            {
                report.ActiveConfigSource = "NotInstalled";
                report.InspectionMethod = "ServiceController";
                PopulateNotInstalledResults(report, cfg);
                return report;
            }

            // 2. Method 1: Run Sysmon64.exe / Sysmon.exe -c to dump exact active filtering rules
            string sysmonExe = FindSysmonExecutable();
            if (!string.IsNullOrEmpty(sysmonExe))
            {
                string dumpOutput = RunSysmonDump(sysmonExe);
                if (!string.IsNullOrWhiteSpace(dumpOutput))
                {
                    SysmonCoverageReport parsed = ParseSysmonDumpOutput(dumpOutput, cfg);
                    parsed.IsSysmonInstalled = true;
                    parsed.IsSysmonRunning = report.IsSysmonRunning;
                    parsed.ServiceName = report.ServiceName;
                    EnrichWithEvent16Metadata(parsed);
                    return parsed;
                }
            }

            // 3. Method 2: Registry fallback (HKLM\SYSTEM\CurrentControlSet\Services\SysmonDrv\Parameters)
            InspectViaRegistryAndEvent16(report, cfg);
            return report;
        }

        /// <summary>
        /// Pure parser for `Sysmon64.exe -c` output, suitable for both live auditing and offline unit tests.
        /// </summary>
        public static SysmonCoverageReport ParseSysmonDumpOutput(string dumpOutput, SysmonTuningConfig overrideConfig = null)
        {
            SysmonTuningConfig cfg = overrideConfig ?? SysmonRuleEngine.GetConfig();
            SysmonCoverageReport report = new SysmonCoverageReport
            {
                IsSysmonInstalled = true,
                IsSysmonRunning = true,
                InspectionMethod = "SysmonCLI (-c)"
            };

            string text = dumpOutput ?? "";
            bool noRulesInstalled = text.IndexOf("No rules installed", StringComparison.OrdinalIgnoreCase) >= 0;

            Match cfgMatch = Regex.Match(text, @"Configuration file:\s*(.+)", RegexOptions.IgnoreCase);
            if (cfgMatch.Success)
            {
                report.ActiveConfigFile = cfgMatch.Groups[1].Value.Trim();
            }

            Match schemaMatch = Regex.Match(text, @"Rule configuration \(version\s+([^\)]+)\)", RegexOptions.IgnoreCase);
            if (schemaMatch.Success)
            {
                report.SchemaVersion = schemaMatch.Groups[1].Value.Trim();
            }

            uint bareOptions = 0;
            if (Regex.IsMatch(text, @"Network connection:\s*enabled", RegexOptions.IgnoreCase)) bareOptions |= 0x1;
            if (Regex.IsMatch(text, @"Image loading:\s*enabled", RegexOptions.IgnoreCase)) bareOptions |= 0x2;

            Dictionary<string, ParsedTagRuleState> tagStates = new Dictionary<string, ParsedTagRuleState>(StringComparer.OrdinalIgnoreCase);

            if (!noRulesInstalled)
            {
                string[] lines = text.Split(new[] { "\r\n", "\n" }, StringSplitOptions.None);
                string currentTag = null;
                string currentOnMatch = null;
                int currentRuleChildren = 0;
                bool currentRuleGroupIsPsp = false;

                Action finalizeCurrent = () =>
                {
                    if (string.IsNullOrEmpty(currentTag) || string.IsNullOrEmpty(currentOnMatch)) return;
                    ParsedTagRuleState state;
                    if (!tagStates.TryGetValue(currentTag, out state))
                    {
                        state = new ParsedTagRuleState();
                        tagStates[currentTag] = state;
                    }
                    if (currentRuleGroupIsPsp) state.HasPspRuleGroup = true;

                    if (currentOnMatch.Equals("exclude", StringComparison.OrdinalIgnoreCase))
                    {
                        state.HasExcludeBlock = true;
                    }
                    else if (currentOnMatch.Equals("include", StringComparison.OrdinalIgnoreCase))
                    {
                        if (currentRuleChildren > 0) state.HasNonEmptyIncludeBlock = true;
                        else state.HasEmptyIncludeBlock = true;
                    }
                };

                Regex headerRegex = new Regex(@"^\s*-\s*([A-Za-z]+)\s+onmatch:\s*(include|exclude)", RegexOptions.IgnoreCase);
                Regex groupNameRegex = new Regex(@"RuleGroup.*name\s*[:=]\s*""?([^""\s>]+)", RegexOptions.IgnoreCase);

                foreach (string rawLine in lines)
                {
                    string trimmed = rawLine.Trim();
                    if (string.IsNullOrEmpty(trimmed)) continue;

                    Match gm = groupNameRegex.Match(trimmed);
                    if (gm.Success)
                    {
                        currentRuleGroupIsPsp = gm.Groups[1].Value.StartsWith("PSP_", StringComparison.OrdinalIgnoreCase);
                    }

                    Match hm = headerRegex.Match(rawLine);
                    if (hm.Success)
                    {
                        finalizeCurrent();
                        currentTag = hm.Groups[1].Value.Trim();
                        currentOnMatch = hm.Groups[2].Value.Trim();
                        currentRuleChildren = 0;
                        continue;
                    }

                    if (!string.IsNullOrEmpty(currentTag))
                    {
                        // Child rule lines in `Sysmon -c` are indented and contain "filter:" (e.g. "TargetImage filter: end with value: '\lsass.exe'")
                        if (trimmed.IndexOf("filter:", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            trimmed.StartsWith("Compound Rule", StringComparison.OrdinalIgnoreCase))
                        {
                            currentRuleChildren++;
                        }
                    }
                }
                finalizeCurrent();
            }

            // Detect whether this config came from PSP
            bool isPspConfig = (!string.IsNullOrEmpty(report.ActiveConfigFile) &&
                                (report.ActiveConfigFile.IndexOf("psp_sysmon", StringComparison.OrdinalIgnoreCase) >= 0));
            if (!isPspConfig)
            {
                foreach (ParsedTagRuleState st in tagStates.Values)
                {
                    if (st.HasPspRuleGroup)
                    {
                        isPspConfig = true;
                        break;
                    }
                }
            }

            report.MatchesPspGeneratedConfig = isPspConfig;
            report.ActiveConfigSource = noRulesInstalled ? "BareDefault" : (isPspConfig ? "PSP" : "CustomThirdParty");

            Dictionary<string, SysmonRuleBase> rulesByName = cfg.GetAllRulesByName();
            foreach (RuleMapping mapping in RuleMappings)
            {
                SysmonRuleBase ruleObj;
                bool enabled = cfg.MasterEnabled && rulesByName.TryGetValue(mapping.RuleName, out ruleObj) && ruleObj != null && ruleObj.Enabled;

                if (!enabled)
                {
                    report.RuleResults.Add(new SysmonRuleCoverageItem
                    {
                        RuleName = mapping.RuleName,
                        EventIds = mapping.EventIds,
                        SysmonEventTag = mapping.SysmonTag,
                        Status = SysmonRuleCoverageStatus.DisabledInPsp,
                        Detail = "Disabled in sysmon_tuning.json"
                    });
                    continue;
                }

                if (mapping.AlwaysNative)
                {
                    report.RuleResults.Add(new SysmonRuleCoverageItem
                    {
                        RuleName = mapping.RuleName,
                        EventIds = mapping.EventIds,
                        SysmonEventTag = mapping.SysmonTag,
                        Status = SysmonRuleCoverageStatus.Covered,
                        Detail = "Always emitted natively by Sysmon"
                    });
                    continue;
                }

                if (noRulesInstalled)
                {
                    bool bareEmits = mapping.LoggedByBareDefault || (mapping.BareOptionBit != 0 && (bareOptions & mapping.BareOptionBit) != 0);
                    report.RuleResults.Add(new SysmonRuleCoverageItem
                    {
                        RuleName = mapping.RuleName,
                        EventIds = mapping.EventIds,
                        SysmonEventTag = mapping.SysmonTag,
                        Status = bareEmits ? SysmonRuleCoverageStatus.Covered : SysmonRuleCoverageStatus.MissingInSysmon,
                        Detail = bareEmits
                            ? "Emitted by bare Sysmon installation"
                            : "NOT emitted by bare Sysmon (no XML config loaded) - run -sysmon-apply"
                    });
                    continue;
                }

                // Check one or more Sysmon tags (e.g., FileDeleteDetected|FileDelete)
                string[] candidateTags = mapping.SysmonTag.Split('|');
                bool coveredBroad = false;
                bool coveredInclude = false;
                bool explicitlyEmpty = false;

                foreach (string tag in candidateTags)
                {
                    ParsedTagRuleState st;
                    if (tagStates.TryGetValue(tag, out st))
                    {
                        if (st.HasExcludeBlock) coveredBroad = true;
                        if (st.HasNonEmptyIncludeBlock) coveredInclude = true;
                        if (st.HasEmptyIncludeBlock) explicitlyEmpty = true;
                    }
                }

                if (coveredBroad)
                {
                    report.RuleResults.Add(new SysmonRuleCoverageItem
                    {
                        RuleName = mapping.RuleName,
                        EventIds = mapping.EventIds,
                        SysmonEventTag = mapping.SysmonTag,
                        Status = SysmonRuleCoverageStatus.Covered,
                        Detail = "Active in Sysmon (onmatch=exclude)"
                    });
                }
                else if (coveredInclude)
                {
                    report.RuleResults.Add(new SysmonRuleCoverageItem
                    {
                        RuleName = mapping.RuleName,
                        EventIds = mapping.EventIds,
                        SysmonEventTag = mapping.SysmonTag,
                        Status = isPspConfig ? SysmonRuleCoverageStatus.Covered : SysmonRuleCoverageStatus.CoveredCustomFilter,
                        Detail = isPspConfig
                            ? "Active in PSP Sysmon config (onmatch=include)"
                            : "Custom onmatch=include filter active in existing Sysmon config (verify patterns or use -sysmon-merge)"
                    });
                }
                else
                {
                    report.RuleResults.Add(new SysmonRuleCoverageItem
                    {
                        RuleName = mapping.RuleName,
                        EventIds = mapping.EventIds,
                        SysmonEventTag = mapping.SysmonTag,
                        Status = SysmonRuleCoverageStatus.MissingInSysmon,
                        Detail = explicitlyEmpty
                            ? "DISABLED in active Sysmon config (empty onmatch=include) - alerts will NOT fire"
                            : "NOT configured in active Sysmon config - alerts will NOT fire"
                    });
                }
            }

            return report;
        }

        private static void InspectViaRegistryAndEvent16(SysmonCoverageReport report, SysmonTuningConfig cfg)
        {
            report.InspectionMethod = "Registry + Event 16";
            bool hasRulesBlob = false;
            uint options = 0;

            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\SysmonDrv\Parameters", false))
                {
                    if (key != null)
                    {
                        byte[] rulesBlob = key.GetValue("Rules") as byte[];
                        hasRulesBlob = rulesBlob != null && rulesBlob.Length > 0;
                        object optObj = key.GetValue("Options");
                        if (optObj != null)
                        {
                            options = Convert.ToUInt32(optObj);
                        }
                    }
                }
            }
            catch
            {
            }

            EnrichWithEvent16Metadata(report);

            if (!hasRulesBlob)
            {
                report.ActiveConfigSource = "BareDefault";
                Dictionary<string, SysmonRuleBase> rulesByName = cfg.GetAllRulesByName();
                foreach (RuleMapping mapping in RuleMappings)
                {
                    SysmonRuleBase ruleObj;
                    bool enabled = cfg.MasterEnabled && rulesByName.TryGetValue(mapping.RuleName, out ruleObj) && ruleObj != null && ruleObj.Enabled;
                    if (!enabled)
                    {
                        report.RuleResults.Add(new SysmonRuleCoverageItem
                        {
                            RuleName = mapping.RuleName,
                            EventIds = mapping.EventIds,
                            SysmonEventTag = mapping.SysmonTag,
                            Status = SysmonRuleCoverageStatus.DisabledInPsp,
                            Detail = "Disabled in sysmon_tuning.json"
                        });
                        continue;
                    }

                    bool bareEmits = mapping.AlwaysNative || mapping.LoggedByBareDefault ||
                                     (mapping.BareOptionBit != 0 && (options & mapping.BareOptionBit) != 0);
                    report.RuleResults.Add(new SysmonRuleCoverageItem
                    {
                        RuleName = mapping.RuleName,
                        EventIds = mapping.EventIds,
                        SysmonEventTag = mapping.SysmonTag,
                        Status = bareEmits ? SysmonRuleCoverageStatus.Covered : SysmonRuleCoverageStatus.MissingInSysmon,
                        Detail = bareEmits
                            ? "Emitted by bare Sysmon installation"
                            : "NOT emitted by bare Sysmon (no XML config loaded) - run -sysmon-apply"
                    });
                }
                return;
            }

            report.ActiveConfigSource = report.MatchesPspGeneratedConfig ? "PSP" : "CustomThirdParty";
            Dictionary<string, SysmonRuleBase> allRules = cfg.GetAllRulesByName();
            foreach (RuleMapping mapping in RuleMappings)
            {
                SysmonRuleBase ruleObj;
                bool enabled = cfg.MasterEnabled && allRules.TryGetValue(mapping.RuleName, out ruleObj) && ruleObj != null && ruleObj.Enabled;
                if (!enabled)
                {
                    report.RuleResults.Add(new SysmonRuleCoverageItem
                    {
                        RuleName = mapping.RuleName,
                        EventIds = mapping.EventIds,
                        SysmonEventTag = mapping.SysmonTag,
                        Status = SysmonRuleCoverageStatus.DisabledInPsp,
                        Detail = "Disabled in sysmon_tuning.json"
                    });
                }
                else if (mapping.AlwaysNative || report.MatchesPspGeneratedConfig)
                {
                    report.RuleResults.Add(new SysmonRuleCoverageItem
                    {
                        RuleName = mapping.RuleName,
                        EventIds = mapping.EventIds,
                        SysmonEventTag = mapping.SysmonTag,
                        Status = SysmonRuleCoverageStatus.Covered,
                        Detail = mapping.AlwaysNative ? "Always emitted natively by Sysmon" : "Matches PSP generated Sysmon config"
                    });
                }
                else
                {
                    report.RuleResults.Add(new SysmonRuleCoverageItem
                    {
                        RuleName = mapping.RuleName,
                        EventIds = mapping.EventIds,
                        SysmonEventTag = mapping.SysmonTag,
                        Status = SysmonRuleCoverageStatus.Unknown,
                        Detail = "Custom Sysmon config detected (Sysmon.exe not found to inspect exact rules; run -sysmon-merge or -sysmon-apply)"
                    });
                }
            }
        }

        private static void PopulateNotInstalledResults(SysmonCoverageReport report, SysmonTuningConfig cfg)
        {
            Dictionary<string, SysmonRuleBase> allRules = cfg.GetAllRulesByName();
            foreach (RuleMapping mapping in RuleMappings)
            {
                SysmonRuleBase ruleObj;
                bool enabled = cfg.MasterEnabled && allRules.TryGetValue(mapping.RuleName, out ruleObj) && ruleObj != null && ruleObj.Enabled;
                report.RuleResults.Add(new SysmonRuleCoverageItem
                {
                    RuleName = mapping.RuleName,
                    EventIds = mapping.EventIds,
                    SysmonEventTag = mapping.SysmonTag,
                    Status = enabled ? SysmonRuleCoverageStatus.MissingInSysmon : SysmonRuleCoverageStatus.DisabledInPsp,
                    Detail = enabled ? "Sysmon is not installed (run -sysmon to install with PSP config)" : "Disabled in sysmon_tuning.json"
                });
            }
        }

        private static void EnrichWithEvent16Metadata(SysmonCoverageReport report)
        {
            try
            {
                EventLogQuery query = new EventLogQuery("Microsoft-Windows-Sysmon/Operational", PathType.LogName, "*[System[EventID=16]]");
                query.ReverseDirection = true;
                using (EventLogReader reader = new EventLogReader(query))
                {
                    EventRecord rec = reader.ReadEvent();
                    if (rec != null)
                    {
                        using (rec)
                        {
                            SysmonEventData evt = SysmonEventData.Parse(rec);
                            string cfgFile = evt.Get("Configuration");
                            string cfgHash = evt.Get("ConfigurationFileHash");
                            if (!string.IsNullOrEmpty(cfgFile) && string.IsNullOrEmpty(report.ActiveConfigFile))
                            {
                                report.ActiveConfigFile = cfgFile;
                            }
                            if (!string.IsNullOrEmpty(cfgFile) && cfgFile.IndexOf("psp_sysmon", StringComparison.OrdinalIgnoreCase) >= 0)
                            {
                                report.MatchesPspGeneratedConfig = true;
                            }
                            else if (!string.IsNullOrEmpty(cfgHash) && File.Exists(SysmonRuleEngine.GeneratedXmlConfigPath))
                            {
                                string pspHash = ToastActionHandler.ComputeSha256(SysmonRuleEngine.GeneratedXmlConfigPath);
                                if (cfgHash.IndexOf(pspHash, StringComparison.OrdinalIgnoreCase) >= 0)
                                {
                                    report.MatchesPspGeneratedConfig = true;
                                }
                            }
                        }
                    }
                }
            }
            catch
            {
            }
        }

        private static string FindSysmonExecutable()
        {
            string toolsDir = Path.Combine(Helper.path, "Tools", "Sysmon");
            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string[] candidates = new[]
            {
                Path.Combine(winDir, "Sysmon64.exe"),
                Path.Combine(winDir, "Sysmon.exe"),
                Path.Combine(toolsDir, "Sysmon64.exe"),
                Path.Combine(toolsDir, "Sysmon.exe")
            };

            foreach (string path in candidates)
            {
                if (File.Exists(path)) return path;
            }
            return null;
        }

        private static string RunSysmonDump(string sysmonExePath)
        {
            try
            {
                Process p = new Process();
                p.StartInfo.FileName = sysmonExePath;
                p.StartInfo.Arguments = "-c";
                p.StartInfo.UseShellExecute = false;
                p.StartInfo.RedirectStandardOutput = true;
                p.StartInfo.RedirectStandardError = true;
                p.StartInfo.CreateNoWindow = true;
                p.Start();
                string stdout = p.StandardOutput.ReadToEnd();
                string stderr = p.StandardError.ReadToEnd();
                p.WaitForExit(10000);
                return stdout + "\n" + stderr;
            }
            catch
            {
                return null;
            }
        }
    }
}
