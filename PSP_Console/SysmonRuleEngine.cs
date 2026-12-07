using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.Serialization.Json;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

namespace PSP_Console
{
    public class SysmonEventData
    {
        public int EventId { get; set; }
        public string RecordId { get; set; }
        public string RawXml { get; set; }
        public Dictionary<string, string> Fields { get; set; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        public string Get(string fieldName)
        {
            if (string.IsNullOrEmpty(fieldName) || Fields == null)
            {
                return "";
            }
            string val;
            return Fields.TryGetValue(fieldName, out val) ? (val ?? "") : "";
        }

        public static SysmonEventData Parse(EventRecord record)
        {
            if (record == null) return null;
            string xml = record.ToXml();
            SysmonEventData data = ParseXml(xml);
            if (data != null)
            {
                if (data.EventId <= 0)
                {
                    data.EventId = record.Id;
                }
                if (string.IsNullOrEmpty(data.RecordId) && record.RecordId.HasValue)
                {
                    data.RecordId = record.RecordId.Value.ToString();
                }
            }
            return data;
        }

        public static SysmonEventData ParseXml(string xml)
        {
            if (string.IsNullOrWhiteSpace(xml))
            {
                return null;
            }

            SysmonEventData result = new SysmonEventData
            {
                RawXml = xml
            };

            try
            {
                XDocument doc = XDocument.Parse(xml);
                XElement root = doc.Root;
                if (root == null) return result;

                foreach (XElement elem in root.Descendants())
                {
                    string localName = elem.Name.LocalName;
                    if (localName.Equals("EventID", StringComparison.OrdinalIgnoreCase))
                    {
                        int parsedId;
                        if (int.TryParse(elem.Value.Trim(), out parsedId))
                        {
                            result.EventId = parsedId;
                        }
                    }
                    else if (localName.Equals("EventRecordID", StringComparison.OrdinalIgnoreCase))
                    {
                        result.RecordId = elem.Value.Trim();
                    }
                    else if (localName.Equals("Data", StringComparison.OrdinalIgnoreCase))
                    {
                        XAttribute nameAttr = elem.Attribute("Name");
                        if (nameAttr != null && !string.IsNullOrEmpty(nameAttr.Value))
                        {
                            result.Fields[nameAttr.Value] = elem.Value ?? "";
                        }
                    }
                }
            }
            catch
            {
            }

            return result;
        }
    }

    public class SysmonAlertMatch
    {
        public string RuleName { get; set; }
        public int EventId { get; set; }
        public string Severity { get; set; }
        public string Title { get; set; }
        public string Reason { get; set; }
        public List<string> Lines { get; set; } = new List<string>();
        public string PrimaryProcessPath { get; set; }
        public string PrimaryProcessId { get; set; }
        public string FilePathForVt { get; set; }
        public string RemoteIp { get; set; }
        public string DedupeKey { get; set; }
    }

    public class SysmonRuleSummary
    {
        public string RuleName { get; set; }
        public string EventIds { get; set; }
        public bool Enabled { get; set; }
        public string Severity { get; set; }
        public int CooldownSeconds { get; set; }
        public int ExclusionCount { get; set; }
        public string Notes { get; set; }
    }

    public static class SysmonRuleEngine
    {
        public static readonly string ConfigFilePath = Path.Combine(Helper.path, "sysmon_tuning.json");
        public static readonly string GeneratedXmlConfigPath = Path.Combine(Helper.path, "psp_sysmon_config.xml");

        private static readonly object _configLock = new object();
        private static readonly object _cooldownLock = new object();
        private static readonly object _sigCacheLock = new object();

        private static SysmonTuningConfig _config;
        private static DateTime _lastLoadedWriteUtc = DateTime.MinValue;
        private static FileSystemWatcher _configWatcher;

        private static readonly Dictionary<string, DateTime> _cooldownCache = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private static readonly Dictionary<string, bool> _microsoftSignedCache = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);

        public static event Action ConfigReloaded;

        public static SysmonTuningConfig GetConfig(bool forceReload = false)
        {
            lock (_configLock)
            {
                if (!forceReload && _config != null)
                {
                    if (_config.AutoReloadConfig && File.Exists(ConfigFilePath))
                    {
                        try
                        {
                            DateTime writeUtc = File.GetLastWriteTimeUtc(ConfigFilePath);
                            if (writeUtc <= _lastLoadedWriteUtc)
                            {
                                return _config;
                            }
                        }
                        catch
                        {
                            return _config;
                        }
                    }
                    else
                    {
                        return _config;
                    }
                }

                SysmonTuningConfig loaded = TryLoadConfigFromPath(ConfigFilePath);
                if (loaded == null)
                {
                    loaded = SysmonTuningConfig.CreateDefault("Balanced");
                    SaveConfigToPath(loaded, ConfigFilePath);
                }
                else
                {
                    loaded.EnsureDefaultsPopulated();
                }

                _config = loaded;
                try
                {
                    if (File.Exists(ConfigFilePath))
                    {
                        _lastLoadedWriteUtc = File.GetLastWriteTimeUtc(ConfigFilePath);
                    }
                }
                catch
                {
                }

                return _config;
            }
        }

        public static SysmonTuningConfig TryLoadConfigFromPath(string filePath)
        {
            try
            {
                if (!File.Exists(filePath))
                {
                    return null;
                }

                byte[] bytes = File.ReadAllBytes(filePath);
                if (bytes.Length == 0)
                {
                    return null;
                }

                // Strip UTF-8 BOM if present (e.g., when edited in Windows Notepad)
                int offset = 0;
                if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
                {
                    offset = 3;
                }

                using (MemoryStream ms = new MemoryStream(bytes, offset, bytes.Length - offset))
                {
                    DataContractJsonSerializer serializer = new DataContractJsonSerializer(typeof(SysmonTuningConfig));
                    SysmonTuningConfig cfg = (SysmonTuningConfig)serializer.ReadObject(ms);
                    if (cfg != null)
                    {
                        cfg.EnsureDefaultsPopulated();
                    }
                    return cfg;
                }
            }
            catch (Exception ex)
            {
                Helper.WriteToLog("Failed to read sysmon_tuning.json (" + filePath + "): " + ex.Message, "ERROR");
                return null;
            }
        }

        public static void SaveConfig(SysmonTuningConfig config)
        {
            lock (_configLock)
            {
                if (config == null)
                {
                    return;
                }
                config.EnsureDefaultsPopulated();
                SaveConfigToPath(config, ConfigFilePath);
                _config = config;
                try
                {
                    if (File.Exists(ConfigFilePath))
                    {
                        _lastLoadedWriteUtc = File.GetLastWriteTimeUtc(ConfigFilePath);
                    }
                }
                catch
                {
                }
            }

            NotifyConfigReloaded();
        }

        public static void SaveConfigToPath(SysmonTuningConfig config, string filePath)
        {
            try
            {
                string dir = Path.GetDirectoryName(filePath);
                if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                {
                    Directory.CreateDirectory(dir);
                }

                string prettyJson = SerializePrettyJson(config);
                File.WriteAllText(filePath, prettyJson, new UTF8Encoding(false));
            }
            catch (Exception ex)
            {
                Helper.WriteToLog("Failed to save sysmon_tuning.json (" + filePath + "): " + ex.Message, "ERROR");
            }
        }

        public static string SerializePrettyJson(SysmonTuningConfig config)
        {
            using (MemoryStream ms = new MemoryStream())
            {
                using (XmlDictionaryWriter writer = JsonReaderWriterFactory.CreateJsonWriter(ms, Encoding.UTF8, false, true, "  "))
                {
                    DataContractJsonSerializer serializer = new DataContractJsonSerializer(typeof(SysmonTuningConfig));
                    serializer.WriteObject(writer, config);
                    writer.Flush();
                }
                return Encoding.UTF8.GetString(ms.ToArray());
            }
        }

        public static void StartConfigWatcher()
        {
            lock (_configLock)
            {
                GetConfig();
                if (_configWatcher != null)
                {
                    return;
                }

                try
                {
                    string dir = Path.GetDirectoryName(ConfigFilePath);
                    string fileName = Path.GetFileName(ConfigFilePath);
                    if (!Directory.Exists(dir))
                    {
                        Directory.CreateDirectory(dir);
                    }

                    _configWatcher = new FileSystemWatcher(dir, fileName)
                    {
                        NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.CreationTime | NotifyFilters.Size | NotifyFilters.FileName
                    };
                    _configWatcher.Changed += OnConfigFileChanged;
                    _configWatcher.Created += OnConfigFileChanged;
                    _configWatcher.Renamed += OnConfigFileChanged;
                    _configWatcher.EnableRaisingEvents = true;
                }
                catch (Exception ex)
                {
                    Helper.WriteToLog("Could not start FileSystemWatcher for sysmon_tuning.json: " + ex.Message, "ERROR");
                }
            }
        }

        public static void StopConfigWatcher()
        {
            lock (_configLock)
            {
                if (_configWatcher != null)
                {
                    try
                    {
                        _configWatcher.EnableRaisingEvents = false;
                        _configWatcher.Dispose();
                    }
                    catch
                    {
                    }
                    _configWatcher = null;
                }
            }
        }

        private static void OnConfigFileChanged(object sender, FileSystemEventArgs e)
        {
            try
            {
                SysmonTuningConfig current = _config;
                if (current != null && !current.AutoReloadConfig)
                {
                    return;
                }

                // Brief wait in case editor is still flushing file write
                System.Threading.Thread.Sleep(150);
                SysmonTuningConfig reloaded = TryLoadConfigFromPath(ConfigFilePath);
                if (reloaded != null)
                {
                    lock (_configLock)
                    {
                        _config = reloaded;
                        _lastLoadedWriteUtc = File.GetLastWriteTimeUtc(ConfigFilePath);
                    }
                    Helper.WriteToLog("Hot-reloaded Sysmon tuning configuration (Profile: " + reloaded.Profile + ").", "OUTPUT");
                    NotifyConfigReloaded();
                }
            }
            catch
            {
            }
        }

        private static void NotifyConfigReloaded()
        {
            Action handler = ConfigReloaded;
            if (handler != null)
            {
                try
                {
                    handler();
                }
                catch
                {
                }
            }
        }

        public static bool SetRuleEnabled(string ruleName, bool enabled, out string message)
        {
            message = "";
            if (string.IsNullOrWhiteSpace(ruleName))
            {
                message = "Rule name cannot be empty.";
                return false;
            }

            SysmonTuningConfig cfg = GetConfig(true);
            Dictionary<string, SysmonRuleBase> rules = cfg.GetAllRulesByName();

            if (ruleName.Equals("all", StringComparison.OrdinalIgnoreCase))
            {
                foreach (SysmonRuleBase rule in rules.Values)
                {
                    rule.Enabled = enabled;
                }
                cfg.Profile = "Custom";
                SaveConfig(cfg);
                message = (enabled ? "Enabled" : "Disabled") + " all " + rules.Count + " Sysmon detection rules.";
                return true;
            }

            SysmonRuleBase target;
            if (!rules.TryGetValue(ruleName.Trim(), out target))
            {
                message = "Unknown Sysmon rule '" + ruleName + "'. Run -sysmon-list to see valid rule names.";
                return false;
            }

            target.Enabled = enabled;
            cfg.Profile = "Custom";
            SaveConfig(cfg);
            message = (enabled ? "Enabled" : "Disabled") + " Sysmon rule '" + ruleName.Trim() + "'.";
            return true;
        }

        public static bool ApplyProfile(string profileName, out string message)
        {
            message = "";
            SysmonTuningConfig cfg = GetConfig(true);
            if (!cfg.ApplyProfilePreset(profileName))
            {
                message = "Unknown profile '" + profileName + "'. Valid profiles: Balanced, Strict, Minimal.";
                return false;
            }

            SaveConfig(cfg);
            message = "Applied Sysmon tuning profile '" + cfg.Profile + "' to " + ConfigFilePath;
            return true;
        }

        public static bool AddProcessExclusion(string ruleNameOrGlobal, string processOrPattern, out string message)
        {
            message = "";
            if (string.IsNullOrWhiteSpace(processOrPattern))
            {
                message = "Exclusion value cannot be empty.";
                return false;
            }

            string trimmedValue = processOrPattern.Trim();
            SysmonTuningConfig cfg = GetConfig(true);

            if (string.IsNullOrWhiteSpace(ruleNameOrGlobal) ||
                ruleNameOrGlobal.Equals("global", StringComparison.OrdinalIgnoreCase))
            {
                if (!ContainsIgnoreCase(cfg.GlobalExcludedProcesses, trimmedValue))
                {
                    cfg.GlobalExcludedProcesses.Add(trimmedValue);
                    SaveConfig(cfg);
                    message = "Added '" + trimmedValue + "' to GlobalExcludedProcesses.";
                }
                else
                {
                    message = "'" + trimmedValue + "' is already in GlobalExcludedProcesses.";
                }
                return true;
            }

            Dictionary<string, SysmonRuleBase> rules = cfg.GetAllRulesByName();
            SysmonRuleBase target;
            if (!rules.TryGetValue(ruleNameOrGlobal.Trim(), out target))
            {
                message = "Unknown Sysmon rule '" + ruleNameOrGlobal + "'. Use 'global' or a rule name from -sysmon-list.";
                return false;
            }

            if (target.ExcludedProcesses == null)
            {
                target.ExcludedProcesses = new List<string>();
            }

            if (!ContainsIgnoreCase(target.ExcludedProcesses, trimmedValue))
            {
                target.ExcludedProcesses.Add(trimmedValue);
                SaveConfig(cfg);
                message = "Excluded '" + trimmedValue + "' from Sysmon rule '" + ruleNameOrGlobal.Trim() + "'.";
            }
            else
            {
                message = "'" + trimmedValue + "' is already excluded from Sysmon rule '" + ruleNameOrGlobal.Trim() + "'.";
            }
            return true;
        }

        public static List<SysmonRuleSummary> GetRuleSummaries(SysmonTuningConfig overrideConfig = null)
        {
            SysmonTuningConfig cfg = overrideConfig ?? GetConfig();
            return new List<SysmonRuleSummary>
            {
                MakeSummary(SysmonRuleNames.ProcessCreation, "1", cfg.ProcessCreation),
                MakeSummary(SysmonRuleNames.Timestomping, "2", cfg.Timestomping),
                MakeSummary(SysmonRuleNames.SuspiciousNetworkConnect, "3", cfg.SuspiciousNetworkConnect),
                MakeSummary(SysmonRuleNames.SysmonTampering, "4, 16", cfg.SysmonTampering),
                MakeSummary(SysmonRuleNames.VulnerableDriverLoad, "6", cfg.VulnerableDriverLoad),
                MakeSummary(SysmonRuleNames.DllSideloading, "7", cfg.DllSideloading),
                MakeSummary(SysmonRuleNames.UnmanagedDotNetLoad, "7", cfg.UnmanagedDotNetLoad),
                MakeSummary(SysmonRuleNames.RemoteThreadInjection, "8", cfg.RemoteThreadInjection),
                MakeSummary(SysmonRuleNames.RawDiskRead, "9", cfg.RawDiskRead),
                MakeSummary(SysmonRuleNames.LsassMemoryAccess, "10", cfg.LsassMemoryAccess),
                MakeSummary(SysmonRuleNames.RegistryPersistence, "12, 13, 14", cfg.RegistryPersistence),
                MakeSummary(SysmonRuleNames.AlternateDataStreams, "15", cfg.AlternateDataStreams),
                MakeSummary(SysmonRuleNames.SuspiciousNamedPipes, "17, 18", cfg.SuspiciousNamedPipes),
                MakeSummary(SysmonRuleNames.WmiPersistence, "19, 20, 21", cfg.WmiPersistence),
                MakeSummary(SysmonRuleNames.SuspiciousDnsQuery, "22", cfg.SuspiciousDnsQuery),
                MakeSummary(SysmonRuleNames.SuspiciousFileDeletion, "23, 26", cfg.SuspiciousFileDeletion),
                MakeSummary(SysmonRuleNames.ProcessTampering, "25", cfg.ProcessTampering),
                MakeSummary(SysmonRuleNames.ExecutableDropOrBlock, "27, 29", cfg.ExecutableDropOrBlock),
                MakeSummary(SysmonRuleNames.FileShreddingBlocked, "28", cfg.FileShreddingBlocked)
            };
        }

        private static SysmonRuleSummary MakeSummary(string name, string eventIds, SysmonRuleBase rule)
        {
            return new SysmonRuleSummary
            {
                RuleName = name,
                EventIds = eventIds,
                Enabled = rule != null && rule.Enabled,
                Severity = rule != null ? rule.Severity : "Medium",
                CooldownSeconds = rule != null ? rule.CooldownSeconds : 60,
                ExclusionCount = (rule != null && rule.ExcludedProcesses != null) ? rule.ExcludedProcesses.Count : 0,
                Notes = rule != null ? rule.Notes : ""
            };
        }

        public static List<int> GetEnabledEventIds(SysmonTuningConfig overrideConfig = null)
        {
            SysmonTuningConfig cfg = overrideConfig ?? GetConfig();
            HashSet<int> ids = new HashSet<int>();
            if (!cfg.MasterEnabled)
            {
                return new List<int>();
            }

            if (cfg.ProcessCreation.Enabled) ids.Add(1);
            if (cfg.Timestomping.Enabled) ids.Add(2);
            if (cfg.SuspiciousNetworkConnect.Enabled) ids.Add(3);
            if (cfg.SysmonTampering.Enabled)
            {
                if (cfg.SysmonTampering.AlertOnServiceStateChange) ids.Add(4);
                if (cfg.SysmonTampering.AlertOnConfigChange) ids.Add(16);
            }
            if (cfg.VulnerableDriverLoad.Enabled) ids.Add(6);
            if (cfg.DllSideloading.Enabled || cfg.UnmanagedDotNetLoad.Enabled) ids.Add(7);
            if (cfg.RemoteThreadInjection.Enabled) ids.Add(8);
            if (cfg.RawDiskRead.Enabled) ids.Add(9);
            if (cfg.LsassMemoryAccess.Enabled) ids.Add(10);
            if (cfg.RegistryPersistence.Enabled)
            {
                ids.Add(12);
                ids.Add(13);
                ids.Add(14);
            }
            if (cfg.AlternateDataStreams.Enabled) ids.Add(15);
            if (cfg.SuspiciousNamedPipes.Enabled)
            {
                ids.Add(17);
                ids.Add(18);
            }
            if (cfg.WmiPersistence.Enabled)
            {
                ids.Add(19);
                ids.Add(20);
                ids.Add(21);
            }
            if (cfg.SuspiciousDnsQuery.Enabled) ids.Add(22);
            if (cfg.SuspiciousFileDeletion.Enabled)
            {
                ids.Add(23);
                ids.Add(26);
            }
            if (cfg.ProcessTampering.Enabled) ids.Add(25);
            if (cfg.ExecutableDropOrBlock.Enabled)
            {
                ids.Add(27);
                ids.Add(29);
            }
            if (cfg.FileShreddingBlocked.Enabled) ids.Add(28);

            List<int> sorted = new List<int>(ids);
            sorted.Sort();
            return sorted;
        }

        public static string BuildEnabledEventIdsXPath(SysmonTuningConfig overrideConfig = null)
        {
            List<int> ids = GetEnabledEventIds(overrideConfig);
            if (ids.Count == 0)
            {
                return null;
            }

            List<string> clauses = new List<string>(ids.Count);
            foreach (int id in ids)
            {
                clauses.Add("EventID=" + id);
            }
            return "*[System[" + string.Join(" or ", clauses) + "]]";
        }

        public static void ClearCooldownCache()
        {
            lock (_cooldownLock)
            {
                _cooldownCache.Clear();
            }
        }

        public static List<SysmonAlertMatch> EvaluateEvent(
            SysmonEventData evt,
            SysmonTuningConfig overrideConfig = null,
            bool applyCooldown = true,
            Func<string, bool> microsoftSignedOverride = null)
        {
            List<SysmonAlertMatch> matches = new List<SysmonAlertMatch>();
            if (evt == null)
            {
                return matches;
            }

            SysmonTuningConfig cfg = overrideConfig ?? GetConfig();
            if (cfg == null || !cfg.MasterEnabled)
            {
                return matches;
            }

            // Global user exclusion
            string user = evt.Get("User");
            if (!string.IsNullOrEmpty(user) && MatchesAnyPattern(user, cfg.GlobalExcludedUsers))
            {
                return matches;
            }

            // Global process exclusion (check Image / SourceImage)
            string primaryImg = GetPrimaryImage(evt);
            if (!string.IsNullOrEmpty(primaryImg) && MatchesAnyProcess(primaryImg, cfg.GlobalExcludedProcesses))
            {
                return matches;
            }

            Func<string, bool> isMsSigned = microsoftSignedOverride ?? IsMicrosoftSignedCached;

            switch (evt.EventId)
            {
                case 1:
                    EvaluateProcessCreation(evt, cfg.ProcessCreation, isMsSigned, matches);
                    break;
                case 2:
                    EvaluateTimestomping(evt, cfg.Timestomping, isMsSigned, matches);
                    break;
                case 3:
                    EvaluateNetworkConnect(evt, cfg.SuspiciousNetworkConnect, matches);
                    break;
                case 4:
                case 16:
                    EvaluateSysmonTampering(evt, cfg.SysmonTampering, matches);
                    break;
                case 6:
                    EvaluateDriverLoad(evt, cfg.VulnerableDriverLoad, matches);
                    break;
                case 7:
                    EvaluateDllSideloading(evt, cfg.DllSideloading, isMsSigned, matches);
                    EvaluateUnmanagedDotNetLoad(evt, cfg.UnmanagedDotNetLoad, matches);
                    break;
                case 8:
                    EvaluateRemoteThreadInjection(evt, cfg.RemoteThreadInjection, isMsSigned, matches);
                    break;
                case 9:
                    EvaluateRawDiskRead(evt, cfg.RawDiskRead, isMsSigned, matches);
                    break;
                case 10:
                    EvaluateLsassAccess(evt, cfg.LsassMemoryAccess, isMsSigned, matches);
                    break;
                case 12:
                case 13:
                case 14:
                    EvaluateRegistryPersistence(evt, cfg.RegistryPersistence, matches);
                    break;
                case 15:
                    EvaluateAlternateDataStreams(evt, cfg.AlternateDataStreams, matches);
                    break;
                case 17:
                case 18:
                    EvaluateNamedPipes(evt, cfg.SuspiciousNamedPipes, matches);
                    break;
                case 19:
                case 20:
                case 21:
                    EvaluateWmiPersistence(evt, cfg.WmiPersistence, matches);
                    break;
                case 22:
                    EvaluateDnsQuery(evt, cfg.SuspiciousDnsQuery, matches);
                    break;
                case 23:
                case 26:
                    EvaluateFileDeletion(evt, cfg.SuspiciousFileDeletion, matches);
                    break;
                case 25:
                    EvaluateProcessTampering(evt, cfg.ProcessTampering, matches);
                    break;
                case 27:
                case 29:
                    EvaluateExecutableDropOrBlock(evt, cfg.ExecutableDropOrBlock, isMsSigned, matches);
                    break;
                case 28:
                    EvaluateFileShredding(evt, cfg.FileShreddingBlocked, matches);
                    break;
            }

            if (!applyCooldown || matches.Count == 0)
            {
                return matches;
            }

            Dictionary<string, SysmonRuleBase> rulesByName = cfg.GetAllRulesByName();
            List<SysmonAlertMatch> filtered = new List<SysmonAlertMatch>();
            foreach (SysmonAlertMatch m in matches)
            {
                int cooldown = cfg.DefaultCooldownSeconds;
                SysmonRuleBase ruleObj;
                if (rulesByName.TryGetValue(m.RuleName, out ruleObj) && ruleObj != null && ruleObj.CooldownSeconds >= 0)
                {
                    cooldown = ruleObj.CooldownSeconds;
                }

                if (!IsInCooldown(m.DedupeKey ?? (m.RuleName + "|" + m.Title), cooldown))
                {
                    filtered.Add(m);
                }
            }

            return filtered;
        }

        private static string GetPrimaryImage(SysmonEventData evt)
        {
            string source = evt.Get("SourceImage");
            if (!string.IsNullOrEmpty(source)) return source;
            string img = evt.Get("Image");
            if (!string.IsNullOrEmpty(img)) return img;
            return "";
        }

        private static void EvaluateProcessCreation(
            SysmonEventData evt,
            ProcessCreationRuleConfig rule,
            Func<string, bool> isMsSigned,
            List<SysmonAlertMatch> matches)
        {
            if (rule == null || !rule.Enabled) return;

            string image = evt.Get("Image");
            string cmdLine = evt.Get("CommandLine");
            string parentImage = evt.Get("ParentImage");
            string pid = evt.Get("ProcessId");
            string user = evt.Get("User");

            if (MatchesAnyProcess(image, rule.ExcludedProcesses)) return;

            List<string> reasons = new List<string>();

            // 1. Suspicious command-line indicators
            string combined = (cmdLine + " " + image).ToLowerInvariant();
            if (rule.SuspiciousIndicators != null)
            {
                foreach (string ind in rule.SuspiciousIndicators)
                {
                    if (!string.IsNullOrWhiteSpace(ind) && combined.Contains(ind.ToLowerInvariant()))
                    {
                        reasons.Add("Suspicious command indicator: '" + ind + "'");
                        break;
                    }
                }
            }

            // 2. Suspicious parent -> child chains
            string parentName = SafeFileName(parentImage);
            string childName = SafeFileName(image);
            if (!string.IsNullOrEmpty(parentName) && !string.IsNullOrEmpty(childName) && rule.SuspiciousParentChildChains != null)
            {
                string pair = parentName + "->" + childName;
                foreach (string chain in rule.SuspiciousParentChildChains)
                {
                    if (string.Equals(pair, chain, StringComparison.OrdinalIgnoreCase))
                    {
                        reasons.Add("Suspicious parent-child execution: " + pair);
                        break;
                    }
                }
            }

            // 3. Execution from suspicious staging path
            if (reasons.Count == 0 && rule.AlertOnSuspiciousPaths && !string.IsNullOrEmpty(image) &&
                MatchesAnyPattern(image, rule.SuspiciousImagePaths))
            {
                if (!rule.SuppressMicrosoftSignedForPathAlerts || !isMsSigned(image))
                {
                    reasons.Add("Executed from suspicious staging path: " + image);
                }
            }

            if (reasons.Count == 0) return;

            string reason = string.Join("; ", reasons);
            matches.Add(new SysmonAlertMatch
            {
                RuleName = SysmonRuleNames.ProcessCreation,
                EventId = 1,
                Severity = rule.Severity,
                Title = "Sysmon [Event 1]: Suspicious Process Created (" + SafeFileName(image) + ")",
                Reason = reason,
                PrimaryProcessPath = image,
                PrimaryProcessId = pid,
                FilePathForVt = image,
                DedupeKey = SysmonRuleNames.ProcessCreation + "|" + image + "|" + reason,
                Lines = new List<string>
                {
                    "Sysmon [" + rule.Severity + "]: Suspicious Process (" + SafeFileName(image) + ")",
                    reason,
                    "Parent: " + SafeFileName(parentImage) + " | User: " + user,
                    "Cmd: " + Truncate(cmdLine, 140)
                }
            });
        }

        private static void EvaluateTimestomping(
            SysmonEventData evt,
            TimestompingRuleConfig rule,
            Func<string, bool> isMsSigned,
            List<SysmonAlertMatch> matches)
        {
            if (rule == null || !rule.Enabled) return;

            string image = evt.Get("Image");
            string targetFile = evt.Get("TargetFilename");
            string pid = evt.Get("ProcessId");
            string newTimeStr = evt.Get("CreationUtcTime");
            string prevTimeStr = evt.Get("PreviousCreationUtcTime");

            if (MatchesAnyProcess(image, rule.ExcludedProcesses)) return;
            if (MatchesAnyPattern(targetFile, rule.ExcludedPaths)) return;

            if (rule.OnlyAlertOnSensitivePaths &&
                rule.SensitiveTargetPaths != null && rule.SensitiveTargetPaths.Count > 0 &&
                !MatchesAnyPattern(targetFile, rule.SensitiveTargetPaths))
            {
                return;
            }

            if (rule.SuppressMicrosoftSignedSources && isMsSigned(image))
            {
                return;
            }

            // Only alert on watched executable/script extensions if configured
            if (rule.TargetExtensions != null && rule.TargetExtensions.Count > 0)
            {
                string ext = SafeExtension(targetFile);
                if (!ContainsIgnoreCase(rule.TargetExtensions, ext))
                {
                    return;
                }
            }

            DateTime newUtc = DateTime.MinValue;
            DateTime prevUtc = DateTime.MinValue;
            double deltaHours = 0;
            bool parsed = TryParseSysmonUtc(newTimeStr, out newUtc) && TryParseSysmonUtc(prevTimeStr, out prevUtc);
            if (parsed)
            {
                deltaHours = Math.Abs((prevUtc - newUtc).TotalHours);
                if (deltaHours < rule.MinTimeDeltaHours)
                {
                    return;
                }
            }

            string reason = parsed
                ? string.Format("Creation time shifted by {0:F1} hours ({1} -> {2})", deltaHours, prevTimeStr, newTimeStr)
                : string.Format("Creation time modified ({0} -> {1})", prevTimeStr, newTimeStr);

            matches.Add(new SysmonAlertMatch
            {
                RuleName = SysmonRuleNames.Timestomping,
                EventId = 2,
                Severity = rule.Severity,
                Title = "Sysmon [Event 2]: Possible Timestomping (" + SafeFileName(targetFile) + ")",
                Reason = reason,
                PrimaryProcessPath = image,
                PrimaryProcessId = pid,
                FilePathForVt = targetFile,
                DedupeKey = SysmonRuleNames.Timestomping + "|" + image + "|" + targetFile,
                Lines = new List<string>
                {
                    "Sysmon [" + rule.Severity + "]: Possible Timestomping",
                    "File: " + targetFile,
                    "Process: " + SafeFileName(image) + " (PID: " + pid + ")",
                    reason
                }
            });
        }

        private static void EvaluateNetworkConnect(
            SysmonEventData evt,
            NetworkConnectRuleConfig rule,
            List<SysmonAlertMatch> matches)
        {
            if (rule == null || !rule.Enabled) return;

            string initiated = evt.Get("Initiated");
            if (string.Equals(initiated, "false", StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            string image = evt.Get("Image");
            string pid = evt.Get("ProcessId");
            string destIp = evt.Get("DestinationIp");
            string destHost = evt.Get("DestinationHostname");
            string destPortStr = evt.Get("DestinationPort");

            if (MatchesAnyProcess(image, rule.ExcludedProcesses)) return;
            if (!MatchesAnyProcess(image, rule.MonitoredProcesses)) return;
            if (MatchesAnyPattern(destIp, rule.ExcludedDestinationIps)) return;
            if (!string.IsNullOrEmpty(destHost) && IsDomainMatch(destHost, rule.ExcludedDestinationHostnames)) return;

            int destPort;
            if (int.TryParse(destPortStr, out destPort) && rule.ExcludedDestinationPorts != null && rule.ExcludedDestinationPorts.Contains(destPort))
            {
                return;
            }

            if (rule.IgnorePrivateIps && IsPrivateOrLocalIp(destIp))
            {
                return;
            }

            string targetDesc = !string.IsNullOrEmpty(destHost) ? (destHost + " (" + destIp + ":" + destPortStr + ")") : (destIp + ":" + destPortStr);
            matches.Add(new SysmonAlertMatch
            {
                RuleName = SysmonRuleNames.SuspiciousNetworkConnect,
                EventId = 3,
                Severity = rule.Severity,
                Title = "Sysmon [Event 3]: Suspicious Outbound Connection (" + SafeFileName(image) + ")",
                Reason = "Monitored process " + SafeFileName(image) + " connected to " + targetDesc,
                PrimaryProcessPath = image,
                PrimaryProcessId = pid,
                FilePathForVt = image,
                RemoteIp = destIp,
                DedupeKey = SysmonRuleNames.SuspiciousNetworkConnect + "|" + image + "|" + destIp + ":" + destPortStr,
                Lines = new List<string>
                {
                    "Sysmon [" + rule.Severity + "]: Suspicious Network Connection",
                    "Process: " + image + " (PID: " + pid + ")",
                    "Destination: " + targetDesc
                }
            });
        }

        private static void EvaluateSysmonTampering(
            SysmonEventData evt,
            SysmonTamperingRuleConfig rule,
            List<SysmonAlertMatch> matches)
        {
            if (rule == null || !rule.Enabled) return;

            if (evt.EventId == 4)
            {
                if (!rule.AlertOnServiceStateChange) return;
                string state = evt.Get("State");
                if (rule.AlertOnlyOnServiceStop &&
                    state.IndexOf("Stopped", StringComparison.OrdinalIgnoreCase) < 0 &&
                    state.IndexOf("Disabled", StringComparison.OrdinalIgnoreCase) < 0)
                {
                    return;
                }

                matches.Add(new SysmonAlertMatch
                {
                    RuleName = SysmonRuleNames.SysmonTampering,
                    EventId = 4,
                    Severity = rule.Severity,
                    Title = "Sysmon [Event 4]: Sysmon Service State Changed (" + state + ")",
                    Reason = "Sysmon service state changed to: " + state,
                    DedupeKey = SysmonRuleNames.SysmonTampering + "|4|" + state,
                    Lines = new List<string>
                    {
                        "Sysmon [" + rule.Severity + "]: Sysmon Service State Changed!",
                        "State: " + state,
                        "Version: " + evt.Get("Version")
                    }
                });
            }
            else if (evt.EventId == 16)
            {
                if (!rule.AlertOnConfigChange) return;
                string configPath = evt.Get("Configuration");
                string configHash = evt.Get("ConfigurationFileHash");

                matches.Add(new SysmonAlertMatch
                {
                    RuleName = SysmonRuleNames.SysmonTampering,
                    EventId = 16,
                    Severity = rule.Severity,
                    Title = "Sysmon [Event 16]: Sysmon Configuration Modified",
                    Reason = "Sysmon configuration changed: " + configPath,
                    DedupeKey = SysmonRuleNames.SysmonTampering + "|16|" + configHash,
                    Lines = new List<string>
                    {
                        "Sysmon [" + rule.Severity + "]: Sysmon Configuration Modified!",
                        "Config: " + (string.IsNullOrEmpty(configPath) ? "(inline/cleared)" : configPath),
                        "Hash: " + configHash
                    }
                });
            }
        }

        private static void EvaluateDriverLoad(
            SysmonEventData evt,
            VulnerableDriverLoadRuleConfig rule,
            List<SysmonAlertMatch> matches)
        {
            if (rule == null || !rule.Enabled) return;

            string driverPath = evt.Get("ImageLoaded");
            string hashes = evt.Get("Hashes");
            string signed = evt.Get("Signed");
            string signature = evt.Get("Signature");
            string sigStatus = evt.Get("SignatureStatus");

            if (MatchesAnyProcess(driverPath, rule.ExcludedDrivers) || MatchesAnyProcess(driverPath, rule.ExcludedProcesses))
            {
                return;
            }

            List<string> reasons = new List<string>();
            string driverName = SafeFileName(driverPath);

            // 1. Known vulnerable BYOVD driver name
            if (!string.IsNullOrEmpty(driverName) && ContainsIgnoreCase(rule.VulnerableDriverNames, driverName))
            {
                reasons.Add("Matches known vulnerable BYOVD driver name (" + driverName + ")");
            }

            // 2. Known vulnerable driver hash
            if (!string.IsNullOrEmpty(hashes) && rule.VulnerableDriverHashes != null)
            {
                foreach (string badHash in rule.VulnerableDriverHashes)
                {
                    if (!string.IsNullOrWhiteSpace(badHash) &&
                        hashes.IndexOf(badHash.Trim(), StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        reasons.Add("Matches known vulnerable BYOVD driver hash");
                        break;
                    }
                }
            }

            // 3. Unsigned or invalid signature
            if (rule.AlertOnUnsignedDrivers && string.Equals(signed, "false", StringComparison.OrdinalIgnoreCase))
            {
                reasons.Add("Driver is UNSIGNED");
            }
            else if (rule.AlertOnInvalidSignatureStatus && !string.IsNullOrEmpty(sigStatus) &&
                     !string.Equals(sigStatus, "Valid", StringComparison.OrdinalIgnoreCase))
            {
                reasons.Add("Driver signature status is '" + sigStatus + "'");
            }

            // 4. Loaded from suspicious non-system path
            if (MatchesAnyPattern(driverPath, rule.SuspiciousDriverPaths))
            {
                reasons.Add("Driver loaded from suspicious path");
            }

            if (reasons.Count == 0) return;

            string reason = string.Join("; ", reasons);
            matches.Add(new SysmonAlertMatch
            {
                RuleName = SysmonRuleNames.VulnerableDriverLoad,
                EventId = 6,
                Severity = rule.Severity,
                Title = "Sysmon [Event 6]: Suspicious / Vulnerable Driver Loaded (" + driverName + ")",
                Reason = reason,
                PrimaryProcessPath = driverPath,
                FilePathForVt = driverPath,
                DedupeKey = SysmonRuleNames.VulnerableDriverLoad + "|" + driverPath + "|" + sigStatus,
                Lines = new List<string>
                {
                    "Sysmon [" + rule.Severity + "]: Suspicious Driver Loaded (" + driverName + ")",
                    reason,
                    "Path: " + driverPath,
                    "Signer: " + (string.IsNullOrEmpty(signature) ? "(none)" : signature) + " [" + sigStatus + "]"
                }
            });
        }

        private static void EvaluateDllSideloading(
            SysmonEventData evt,
            DllSideloadingRuleConfig rule,
            Func<string, bool> isMsSigned,
            List<SysmonAlertMatch> matches)
        {
            if (rule == null || !rule.Enabled) return;

            string hostImage = evt.Get("Image");
            string dllLoaded = evt.Get("ImageLoaded");
            string pid = evt.Get("ProcessId");
            string signed = evt.Get("Signed");
            string sigStatus = evt.Get("SignatureStatus");

            if (MatchesAnyProcess(hostImage, rule.ExcludedProcesses)) return;
            if (MatchesAnyProcess(dllLoaded, rule.ExcludedDllNames)) return;

            // Only flag DLLs loaded from suspicious user-writable paths
            if (!MatchesAnyPattern(dllLoaded, rule.SuspiciousDllPaths))
            {
                return;
            }

            // DLL itself must be unsigned or have invalid signature
            bool dllUntrusted = string.Equals(signed, "false", StringComparison.OrdinalIgnoreCase) ||
                                (!string.IsNullOrEmpty(sigStatus) && !string.Equals(sigStatus, "Valid", StringComparison.OrdinalIgnoreCase));
            if (!dllUntrusted)
            {
                return;
            }

            // Require a Windows system / Microsoft-signed host binary in Balanced mode (avoids 3rd-party app plugin FPs)
            if (rule.RequireMicrosoftSignedHostProcess)
            {
                bool hostIsWindowsSystem = hostImage.IndexOf(@"\Windows\System32\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                           hostImage.IndexOf(@"\Windows\SysWOW64\", StringComparison.OrdinalIgnoreCase) >= 0;
                if (!hostIsWindowsSystem && !isMsSigned(hostImage))
                {
                    return;
                }
            }

            string reason = SafeFileName(hostImage) + " loaded unsigned/untrusted DLL from user-writable path";
            matches.Add(new SysmonAlertMatch
            {
                RuleName = SysmonRuleNames.DllSideloading,
                EventId = 7,
                Severity = rule.Severity,
                Title = "Sysmon [Event 7]: Potential DLL Sideloading (" + SafeFileName(dllLoaded) + ")",
                Reason = reason,
                PrimaryProcessPath = hostImage,
                PrimaryProcessId = pid,
                FilePathForVt = dllLoaded,
                DedupeKey = SysmonRuleNames.DllSideloading + "|" + hostImage + "|" + dllLoaded,
                Lines = new List<string>
                {
                    "Sysmon [" + rule.Severity + "]: Potential DLL Sideloading",
                    "Host: " + SafeFileName(hostImage) + " (PID: " + pid + ")",
                    "Unsigned DLL: " + dllLoaded
                }
            });
        }

        private static void EvaluateUnmanagedDotNetLoad(
            SysmonEventData evt,
            UnmanagedDotNetRuleConfig rule,
            List<SysmonAlertMatch> matches)
        {
            if (rule == null || !rule.Enabled) return;

            string hostImage = evt.Get("Image");
            string dllLoaded = evt.Get("ImageLoaded");
            string pid = evt.Get("ProcessId");

            if (MatchesAnyProcess(hostImage, rule.ExcludedProcesses)) return;
            if (!MatchesAnyProcess(hostImage, rule.NativeNonDotNetProcesses)) return;
            if (!MatchesAnyProcess(dllLoaded, rule.DotNetIndicatorDlls)) return;

            string reason = "Native process " + SafeFileName(hostImage) + " loaded .NET/PowerShell runtime (" + SafeFileName(dllLoaded) + ")";
            matches.Add(new SysmonAlertMatch
            {
                RuleName = SysmonRuleNames.UnmanagedDotNetLoad,
                EventId = 7,
                Severity = rule.Severity,
                Title = "Sysmon [Event 7]: Unmanaged .NET / Reflective Load (" + SafeFileName(hostImage) + ")",
                Reason = reason,
                PrimaryProcessPath = hostImage,
                PrimaryProcessId = pid,
                FilePathForVt = hostImage,
                DedupeKey = SysmonRuleNames.UnmanagedDotNetLoad + "|" + hostImage + "|" + SafeFileName(dllLoaded),
                Lines = new List<string>
                {
                    "Sysmon [" + rule.Severity + "]: Unmanaged .NET / PowerShell Load",
                    reason,
                    "Process: " + hostImage + " (PID: " + pid + ")",
                    "Loaded: " + dllLoaded
                }
            });
        }

        private static void EvaluateRemoteThreadInjection(
            SysmonEventData evt,
            RemoteThreadInjectionRuleConfig rule,
            Func<string, bool> isMsSigned,
            List<SysmonAlertMatch> matches)
        {
            if (rule == null || !rule.Enabled) return;

            string sourceImage = evt.Get("SourceImage");
            string sourcePid = evt.Get("SourceProcessId");
            string targetImage = evt.Get("TargetImage");
            string targetPid = evt.Get("TargetProcessId");
            string startFunction = evt.Get("StartFunction");
            string startModule = evt.Get("StartModule");

            if (MatchesAnyProcess(sourceImage, rule.ExcludedProcesses)) return;
            if (MatchesAnyProcess(targetImage, rule.ExcludedTargetProcesses)) return;

            // Self-thread creation is not cross-process injection
            if (!string.IsNullOrEmpty(sourcePid) && sourcePid == targetPid) return;

            bool highPriorityTarget = MatchesAnyProcess(targetImage, rule.HighPriorityTargets);
            if (rule.AlertOnlyOnHighPriorityTargets && !highPriorityTarget)
            {
                return;
            }

            bool isLsassTarget = targetImage.EndsWith(@"\lsass.exe", StringComparison.OrdinalIgnoreCase);
            if (rule.SuppressMicrosoftSignedSources && !isLsassTarget && isMsSigned(sourceImage))
            {
                return;
            }

            string reason = SafeFileName(sourceImage) + " created remote thread in " + SafeFileName(targetImage);
            if (!string.IsNullOrEmpty(startFunction))
            {
                reason += " (" + startFunction + ")";
            }

            matches.Add(new SysmonAlertMatch
            {
                RuleName = SysmonRuleNames.RemoteThreadInjection,
                EventId = 8,
                Severity = highPriorityTarget ? "Critical" : rule.Severity,
                Title = "Sysmon [Event 8]: Remote Thread Injection (" + SafeFileName(sourceImage) + " -> " + SafeFileName(targetImage) + ")",
                Reason = reason,
                PrimaryProcessPath = sourceImage,
                PrimaryProcessId = sourcePid,
                FilePathForVt = sourceImage,
                DedupeKey = SysmonRuleNames.RemoteThreadInjection + "|" + sourceImage + "|" + targetImage,
                Lines = new List<string>
                {
                    "Sysmon [" + (highPriorityTarget ? "Critical" : rule.Severity) + "]: Remote Thread Injection!",
                    "Source: " + sourceImage + " (PID: " + sourcePid + ")",
                    "Target: " + targetImage + " (PID: " + targetPid + ")",
                    "Start: " + (string.IsNullOrEmpty(startModule) ? "(unbacked memory)" : startModule) + " " + startFunction
                }
            });
        }

        private static void EvaluateRawDiskRead(
            SysmonEventData evt,
            RawDiskReadRuleConfig rule,
            Func<string, bool> isMsSigned,
            List<SysmonAlertMatch> matches)
        {
            if (rule == null || !rule.Enabled) return;

            string image = evt.Get("Image");
            string pid = evt.Get("ProcessId");
            string device = evt.Get("Device");

            if (MatchesAnyProcess(image, rule.ExcludedProcesses)) return;
            if (rule.TargetDevicePatterns != null && rule.TargetDevicePatterns.Count > 0 &&
                !MatchesAnyPattern(device, rule.TargetDevicePatterns))
            {
                return;
            }

            if (rule.SuppressMicrosoftSignedSources && isMsSigned(image))
            {
                return;
            }

            matches.Add(new SysmonAlertMatch
            {
                RuleName = SysmonRuleNames.RawDiskRead,
                EventId = 9,
                Severity = rule.Severity,
                Title = "Sysmon [Event 9]: Raw Disk Read Detected (" + SafeFileName(image) + ")",
                Reason = "Direct raw volume read on " + device + " (possible SAM/NTDS.dit theft)",
                PrimaryProcessPath = image,
                PrimaryProcessId = pid,
                FilePathForVt = image,
                DedupeKey = SysmonRuleNames.RawDiskRead + "|" + image + "|" + device,
                Lines = new List<string>
                {
                    "Sysmon [" + rule.Severity + "]: Raw Disk Read Detected!",
                    "Process: " + image + " (PID: " + pid + ")",
                    "Device: " + device
                }
            });
        }

        private static void EvaluateLsassAccess(
            SysmonEventData evt,
            LsassMemoryAccessRuleConfig rule,
            Func<string, bool> isMsSigned,
            List<SysmonAlertMatch> matches)
        {
            if (rule == null || !rule.Enabled) return;

            string sourceImage = evt.Get("SourceImage");
            string sourcePid = evt.Get("SourceProcessId");
            string targetImage = evt.Get("TargetImage");
            string grantedAccess = evt.Get("GrantedAccess");
            string callTrace = evt.Get("CallTrace");

            if (!MatchesAnyPattern(targetImage, rule.TargetImages)) return;
            if (MatchesAnyProcess(sourceImage, rule.ExcludedProcesses)) return;

            List<string> reasons = new List<string>();

            // Check explicit mask list
            bool maskMatched = false;
            if (!string.IsNullOrEmpty(grantedAccess) && rule.SensitiveAccessMasks != null)
            {
                foreach (string mask in rule.SensitiveAccessMasks)
                {
                    if (string.Equals(grantedAccess.Trim(), mask.Trim(), StringComparison.OrdinalIgnoreCase))
                    {
                        maskMatched = true;
                        reasons.Add("Sensitive GrantedAccess mask: " + grantedAccess);
                        break;
                    }
                }
            }

            // Also parse hex mask and check PROCESS_VM_READ (0x0010) bit
            if (!maskMatched && rule.CheckVmReadBitmask && !string.IsNullOrEmpty(grantedAccess))
            {
                uint maskVal;
                if (TryParseHexUint(grantedAccess, out maskVal) && (maskVal & 0x0010u) != 0)
                {
                    maskMatched = true;
                    reasons.Add("GrantedAccess includes PROCESS_VM_READ (" + grantedAccess + ")");
                }
            }

            // Check CallTrace: high-confidence dump DLLs (dbghelp/dbgcore/comsvcs) always trigger;
            // secondary markers (UNKNOWN) only corroborate when a sensitive VM_READ mask is also present
            bool highConfidenceCallTrace = false;
            if (!string.IsNullOrEmpty(callTrace) && rule.HighConfidenceCallTraceMarkers != null)
            {
                foreach (string marker in rule.HighConfidenceCallTraceMarkers)
                {
                    if (!string.IsNullOrWhiteSpace(marker) &&
                        callTrace.IndexOf(marker, StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        highConfidenceCallTrace = true;
                        reasons.Add("MiniDump CallTrace marker: " + marker);
                        break;
                    }
                }
            }

            if (maskMatched && !highConfidenceCallTrace && !string.IsNullOrEmpty(callTrace) && rule.SecondaryCallTraceMarkers != null)
            {
                foreach (string marker in rule.SecondaryCallTraceMarkers)
                {
                    if (!string.IsNullOrWhiteSpace(marker) &&
                        callTrace.IndexOf(marker, StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        highConfidenceCallTrace = true;
                        reasons.Add("Unbacked CallTrace marker: " + marker);
                        break;
                    }
                }
            }

            if (reasons.Count == 0) return;

            // Suppress Microsoft-signed sources unless CallTrace shows explicit dumping markers
            if (rule.SuppressMicrosoftSignedSources && !highConfidenceCallTrace && isMsSigned(sourceImage))
            {
                return;
            }

            string reason = string.Join("; ", reasons);
            matches.Add(new SysmonAlertMatch
            {
                RuleName = SysmonRuleNames.LsassMemoryAccess,
                EventId = 10,
                Severity = rule.Severity,
                Title = "Sysmon [Event 10]: LSASS Memory Access (" + SafeFileName(sourceImage) + ")",
                Reason = reason,
                PrimaryProcessPath = sourceImage,
                PrimaryProcessId = sourcePid,
                FilePathForVt = sourceImage,
                DedupeKey = SysmonRuleNames.LsassMemoryAccess + "|" + sourceImage + "|" + grantedAccess,
                Lines = new List<string>
                {
                    "Sysmon [" + rule.Severity + "]: Possible LSASS Credential Dumping!",
                    "Source: " + sourceImage + " (PID: " + sourcePid + ")",
                    reason
                }
            });
        }

        private static void EvaluateRegistryPersistence(
            SysmonEventData evt,
            RegistryPersistenceRuleConfig rule,
            List<SysmonAlertMatch> matches)
        {
            if (rule == null || !rule.Enabled) return;

            string image = evt.Get("Image");
            string pid = evt.Get("ProcessId");
            string targetObj = evt.Get("TargetObject");
            string details = evt.Get("Details");
            string eventType = evt.Get("EventType");

            if (MatchesAnyProcess(image, rule.ExcludedProcesses)) return;
            if (MatchesAnyPattern(targetObj, rule.ExcludedTargetPatterns)) return;

            string matchedPattern;
            string reason = null;
            if (TryMatchAnyPattern(targetObj, rule.WatchedRegistryPatterns, out matchedPattern))
            {
                reason = "High-confidence registry tampering/persistence matched '" + matchedPattern + "'";
            }
            else if (TryMatchAnyPattern(targetObj, rule.ValueScopedRegistryPatterns, out matchedPattern))
            {
                if (!rule.RequireSuspiciousDetailsForValueScopedKeys)
                {
                    reason = "Registry " + eventType + " matched '" + matchedPattern + "'";
                }
                else
                {
                    string matchedDetail;
                    if (TryMatchAnyPattern(details, rule.SuspiciousValueIndicators, out matchedDetail))
                    {
                        reason = "Persistence key '" + matchedPattern + "' set to suspicious payload ('" + matchedDetail + "')";
                    }
                }
            }

            if (reason == null)
            {
                return;
            }

            matches.Add(new SysmonAlertMatch
            {
                RuleName = SysmonRuleNames.RegistryPersistence,
                EventId = evt.EventId,
                Severity = rule.Severity,
                Title = "Sysmon [Event " + evt.EventId + "]: Sensitive Registry Modified (" + SafeFileName(image) + ")",
                Reason = reason,
                PrimaryProcessPath = image,
                PrimaryProcessId = pid,
                FilePathForVt = image,
                DedupeKey = SysmonRuleNames.RegistryPersistence + "|" + image + "|" + targetObj,
                Lines = new List<string>
                {
                    "Sysmon [" + rule.Severity + "]: Sensitive Registry Persistence / Tampering",
                    "Process: " + SafeFileName(image) + " (PID: " + pid + ")",
                    "Key: " + Truncate(targetObj, 130),
                    "Details: " + Truncate(details, 120)
                }
            });
        }

        private static void EvaluateAlternateDataStreams(
            SysmonEventData evt,
            AlternateDataStreamsRuleConfig rule,
            List<SysmonAlertMatch> matches)
        {
            if (rule == null || !rule.Enabled) return;

            string image = evt.Get("Image");
            string pid = evt.Get("ProcessId");
            string targetFile = evt.Get("TargetFilename");
            string contents = evt.Get("Contents");

            if (MatchesAnyProcess(image, rule.ExcludedProcesses)) return;

            bool isZoneId = targetFile.EndsWith(":Zone.Identifier", StringComparison.OrdinalIgnoreCase);

            if (isZoneId)
            {
                if (!rule.AlertOnSuspiciousZoneIdentifierDownloads) return;

                string baseFile = targetFile.Substring(0, targetFile.Length - ":Zone.Identifier".Length);
                string ext = SafeExtension(baseFile);
                bool riskyExt = ContainsIgnoreCase(rule.SuspiciousDownloadExtensions, ext);
                string matchedUrl;
                bool riskyUrl = TryMatchAnyPattern(contents, rule.SuspiciousUrlIndicators, out matchedUrl);

                if (!riskyUrl) return;
                if (rule.RequireRiskyExtensionForZoneIdentifier && !riskyExt) return;

                matches.Add(new SysmonAlertMatch
                {
                    RuleName = SysmonRuleNames.AlternateDataStreams,
                    EventId = 15,
                    Severity = rule.Severity,
                    Title = "Sysmon [Event 15]: Suspicious File Downloaded (" + SafeFileName(baseFile) + ")",
                    Reason = "Zone.Identifier matched suspicious download URL '" + matchedUrl + "'",
                    PrimaryProcessPath = image,
                    PrimaryProcessId = pid,
                    FilePathForVt = baseFile,
                    DedupeKey = SysmonRuleNames.AlternateDataStreams + "|MOTW|" + baseFile,
                    Lines = new List<string>
                    {
                        "Sysmon [" + rule.Severity + "]: Suspicious Download (Zone.Identifier)",
                        "File: " + baseFile,
                        "Matched URL indicator: " + matchedUrl,
                        "Process: " + SafeFileName(image)
                    }
                });
                return;
            }

            if (!rule.AlertOnNonZoneIdentifierStreams) return;
            if (MatchesAnyPattern(targetFile, rule.ExcludedStreamNames)) return;

            matches.Add(new SysmonAlertMatch
            {
                RuleName = SysmonRuleNames.AlternateDataStreams,
                EventId = 15,
                Severity = rule.Severity,
                Title = "Sysmon [Event 15]: Hidden Alternate Data Stream Created",
                Reason = "Non-standard NTFS Alternate Data Stream written: " + targetFile,
                PrimaryProcessPath = image,
                PrimaryProcessId = pid,
                FilePathForVt = image,
                DedupeKey = SysmonRuleNames.AlternateDataStreams + "|ADS|" + targetFile,
                Lines = new List<string>
                {
                    "Sysmon [" + rule.Severity + "]: Hidden NTFS Alternate Data Stream!",
                    "Stream: " + targetFile,
                    "Process: " + image + " (PID: " + pid + ")"
                }
            });
        }

        private static void EvaluateNamedPipes(
            SysmonEventData evt,
            NamedPipeRuleConfig rule,
            List<SysmonAlertMatch> matches)
        {
            if (rule == null || !rule.Enabled) return;

            string image = evt.Get("Image");
            string pid = evt.Get("ProcessId");
            string pipeName = evt.Get("PipeName");

            if (MatchesAnyProcess(image, rule.ExcludedProcesses)) return;
            if (MatchesAnyPattern(pipeName, rule.ExcludedPipeNames)) return;

            string reason = null;
            string matchedPattern;
            if (TryMatchAnyPattern(pipeName, rule.SuspiciousPipePatterns, out matchedPattern))
            {
                reason = "Matches known C2 / lateral-movement pipe pattern '" + matchedPattern + "'";
            }
            else if (TryMatchAnyPattern(pipeName, rule.BrowserOnlyPipePatterns, out matchedPattern) &&
                     !MatchesAnyProcess(image, rule.AllowedBrowserProcesses))
            {
                bool isSystemBinary = image.IndexOf(@"\Windows\System32\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                      image.IndexOf(@"\Windows\SysWOW64\", StringComparison.OrdinalIgnoreCase) >= 0;
                if (!rule.OnlyAlertBrowserPipesFromSystemBinaries || isSystemBinary)
                {
                    reason = "Non-browser process (" + SafeFileName(image) + ") used browser IPC pipe '" + matchedPattern + "'";
                }
            }

            if (reason == null) return;

            string actionLabel = evt.EventId == 17 ? "Created" : "Connected";
            matches.Add(new SysmonAlertMatch
            {
                RuleName = SysmonRuleNames.SuspiciousNamedPipes,
                EventId = evt.EventId,
                Severity = rule.Severity,
                Title = "Sysmon [Event " + evt.EventId + "]: Suspicious Named Pipe " + actionLabel + " (" + pipeName + ")",
                Reason = reason,
                PrimaryProcessPath = image,
                PrimaryProcessId = pid,
                FilePathForVt = image,
                DedupeKey = SysmonRuleNames.SuspiciousNamedPipes + "|" + image + "|" + pipeName,
                Lines = new List<string>
                {
                    "Sysmon [" + rule.Severity + "]: Suspicious Named Pipe " + actionLabel + "!",
                    "Pipe: " + pipeName,
                    "Process: " + image + " (PID: " + pid + ")",
                    reason
                }
            });
        }

        private static void EvaluateWmiPersistence(
            SysmonEventData evt,
            WmiPersistenceRuleConfig rule,
            List<SysmonAlertMatch> matches)
        {
            if (rule == null || !rule.Enabled) return;

            string name = evt.Get("Name");
            string consumer = evt.Get("Consumer");
            string filter = evt.Get("Filter");
            string query = evt.Get("Query");
            string destination = evt.Get("Destination");
            string user = evt.Get("User");

            if (!string.IsNullOrEmpty(name) &&
                (MatchesAnyPattern(name, rule.ExcludedFilterNames) || MatchesAnyPattern(name, rule.ExcludedConsumerNames)))
            {
                return;
            }
            if (!string.IsNullOrEmpty(filter) && MatchesAnyPattern(filter, rule.ExcludedFilterNames)) return;
            if (!string.IsNullOrEmpty(consumer) && MatchesAnyPattern(consumer, rule.ExcludedConsumerNames)) return;

            string subType = evt.EventId == 19 ? "WmiEventFilter"
                           : evt.EventId == 20 ? "WmiEventConsumer"
                           : "WmiEventConsumerToFilter";

            string detailLine = evt.EventId == 19 ? ("Query: " + Truncate(query, 130))
                              : evt.EventId == 20 ? ("Destination: " + Truncate(destination, 130))
                              : ("Binding: " + filter + " -> " + consumer);

            matches.Add(new SysmonAlertMatch
            {
                RuleName = SysmonRuleNames.WmiPersistence,
                EventId = evt.EventId,
                Severity = rule.Severity,
                Title = "Sysmon [Event " + evt.EventId + "]: WMI Persistence Detected (" + subType + ")",
                Reason = subType + " activity by " + user,
                DedupeKey = SysmonRuleNames.WmiPersistence + "|" + evt.EventId + "|" + name + "|" + consumer + "|" + filter,
                Lines = new List<string>
                {
                    "Sysmon [" + rule.Severity + "]: WMI Persistence (" + subType + ")!",
                    "User: " + user + (string.IsNullOrEmpty(name) ? "" : (" | Name: " + name)),
                    detailLine
                }
            });
        }

        private static void EvaluateDnsQuery(
            SysmonEventData evt,
            DnsQueryRuleConfig rule,
            List<SysmonAlertMatch> matches)
        {
            if (rule == null || !rule.Enabled) return;

            string image = evt.Get("Image");
            string pid = evt.Get("ProcessId");
            string queryName = (evt.Get("QueryName") ?? "").Trim().TrimEnd('.');

            if (string.IsNullOrEmpty(queryName)) return;
            if (MatchesAnyProcess(image, rule.ExcludedProcesses)) return;

            bool isAllowedDomain = IsDomainMatch(queryName, rule.AllowedDomains) ||
                                   HasAnyPrefix(queryName, rule.AllowedQueryPrefixes);
            List<string> reasons = new List<string>();

            // 1. Suspicious domain lookup (even from browsers)
            string matchedDomain;
            if (TryMatchDomain(queryName, rule.SuspiciousDomains, out matchedDomain))
            {
                reasons.Add("Suspicious domain lookup: " + matchedDomain);
            }

            // 2. LOLBin initiating DNS query (skip benign Microsoft/OS domains)
            if (!isAllowedDomain && MatchesAnyProcess(image, rule.LolBinProcesses))
            {
                reasons.Add("LOLBin DNS query by " + SafeFileName(image));
            }

            // 3. DNS tunneling heuristics (length or high-entropy subdomain)
            if (!isAllowedDomain && rule.EnableTunnelingDetection)
            {
                if (queryName.Length >= rule.MinQueryLengthForTunneling)
                {
                    reasons.Add("Abnormally long DNS query (" + queryName.Length + " chars)");
                }
                else
                {
                    string[] labels = queryName.Split('.');
                    if (labels.Length >= 3)
                    {
                        string leftmost = labels[0];
                        if (leftmost.Length >= rule.MinSubdomainLabelLengthForEntropy)
                        {
                            double entropy = CalculateShannonEntropy(leftmost);
                            if (entropy >= rule.MinSubdomainEntropy)
                            {
                                reasons.Add(string.Format(CultureInfo.InvariantCulture, "High-entropy DNS subdomain ({0:F2} bits, len {1})", entropy, leftmost.Length));
                            }
                        }
                    }
                }
            }

            if (reasons.Count == 0) return;

            string reason = string.Join("; ", reasons);
            matches.Add(new SysmonAlertMatch
            {
                RuleName = SysmonRuleNames.SuspiciousDnsQuery,
                EventId = 22,
                Severity = rule.Severity,
                Title = "Sysmon [Event 22]: Suspicious DNS Query (" + Truncate(queryName, 60) + ")",
                Reason = reason,
                PrimaryProcessPath = image,
                PrimaryProcessId = pid,
                FilePathForVt = image,
                DedupeKey = SysmonRuleNames.SuspiciousDnsQuery + "|" + image + "|" + queryName,
                Lines = new List<string>
                {
                    "Sysmon [" + rule.Severity + "]: Suspicious DNS Query",
                    "Query: " + Truncate(queryName, 120),
                    "Process: " + SafeFileName(image) + " (PID: " + pid + ")",
                    reason
                }
            });
        }

        private static void EvaluateFileDeletion(
            SysmonEventData evt,
            FileDeletionRuleConfig rule,
            List<SysmonAlertMatch> matches)
        {
            if (rule == null || !rule.Enabled) return;

            string image = evt.Get("Image");
            string pid = evt.Get("ProcessId");
            string targetFile = evt.Get("TargetFilename");

            if (MatchesAnyProcess(image, rule.ExcludedProcesses)) return;

            bool pathHit = MatchesAnyPattern(targetFile, rule.WatchedPathPatterns);
            bool extHit = ContainsIgnoreCase(rule.WatchedExtensions, SafeExtension(targetFile));

            // Require path match, and if extensions are configured, require extension match too (except .evtx/.pf anywhere)
            string ext = SafeExtension(targetFile);
            bool criticalArtifact = string.Equals(ext, ".evtx", StringComparison.OrdinalIgnoreCase) ||
                                    string.Equals(ext, ".pf", StringComparison.OrdinalIgnoreCase);

            if (!criticalArtifact && !(pathHit && (rule.WatchedExtensions == null || rule.WatchedExtensions.Count == 0 || extHit)))
            {
                return;
            }

            matches.Add(new SysmonAlertMatch
            {
                RuleName = SysmonRuleNames.SuspiciousFileDeletion,
                EventId = evt.EventId,
                Severity = criticalArtifact ? "High" : rule.Severity,
                Title = "Sysmon [Event " + evt.EventId + "]: Suspicious File Deleted (" + SafeFileName(targetFile) + ")",
                Reason = (criticalArtifact ? "Forensic artifact deleted: " : "Staging file deleted: ") + targetFile,
                PrimaryProcessPath = image,
                PrimaryProcessId = pid,
                FilePathForVt = image,
                DedupeKey = SysmonRuleNames.SuspiciousFileDeletion + "|" + image + "|" + targetFile,
                Lines = new List<string>
                {
                    "Sysmon [" + (criticalArtifact ? "High" : rule.Severity) + "]: Suspicious File Deleted",
                    "File: " + targetFile,
                    "Process: " + image + " (PID: " + pid + ")"
                }
            });
        }

        private static void EvaluateProcessTampering(
            SysmonEventData evt,
            ProcessTamperingRuleConfig rule,
            List<SysmonAlertMatch> matches)
        {
            if (rule == null || !rule.Enabled) return;

            string image = evt.Get("Image");
            string pid = evt.Get("ProcessId");
            string tamperType = evt.Get("Type");

            if (MatchesAnyProcess(image, rule.ExcludedProcesses)) return;

            matches.Add(new SysmonAlertMatch
            {
                RuleName = SysmonRuleNames.ProcessTampering,
                EventId = 25,
                Severity = rule.Severity,
                Title = "Sysmon [Event 25]: Process Tampering / Hollowing (" + SafeFileName(image) + ")",
                Reason = "Sysmon detected process tampering: " + tamperType,
                PrimaryProcessPath = image,
                PrimaryProcessId = pid,
                FilePathForVt = image,
                DedupeKey = SysmonRuleNames.ProcessTampering + "|" + image + "|" + tamperType,
                Lines = new List<string>
                {
                    "Sysmon [" + rule.Severity + "]: Process Hollowing / Tampering Detected!",
                    "Process: " + image + " (PID: " + pid + ")",
                    "Type: " + tamperType
                }
            });
        }

        private static void EvaluateExecutableDropOrBlock(
            SysmonEventData evt,
            ExecutableDropOrBlockRuleConfig rule,
            Func<string, bool> isMsSigned,
            List<SysmonAlertMatch> matches)
        {
            if (rule == null || !rule.Enabled) return;

            string image = evt.Get("Image");
            string pid = evt.Get("ProcessId");
            string targetFile = evt.Get("TargetFilename");

            if (MatchesAnyProcess(image, rule.ExcludedProcesses)) return;

            bool isBlockEvent = evt.EventId == 27;
            if (!isBlockEvent)
            {
                if (!MatchesAnyPattern(targetFile, rule.SuspiciousDropPaths))
                {
                    return;
                }
                if (rule.SuppressMicrosoftSignedSources && isMsSigned(image))
                {
                    return;
                }
            }
            else if (!rule.AlwaysAlertOnBlockEvent27)
            {
                if (!MatchesAnyPattern(targetFile, rule.SuspiciousDropPaths))
                {
                    return;
                }
            }

            string headline = isBlockEvent ? "Executable Write Blocked by Sysmon" : "Executable Dropped in Staging Path";
            matches.Add(new SysmonAlertMatch
            {
                RuleName = SysmonRuleNames.ExecutableDropOrBlock,
                EventId = evt.EventId,
                Severity = isBlockEvent ? "Critical" : rule.Severity,
                Title = "Sysmon [Event " + evt.EventId + "]: " + headline + " (" + SafeFileName(targetFile) + ")",
                Reason = headline + ": " + targetFile,
                PrimaryProcessPath = image,
                PrimaryProcessId = pid,
                FilePathForVt = isBlockEvent ? image : targetFile,
                DedupeKey = SysmonRuleNames.ExecutableDropOrBlock + "|" + evt.EventId + "|" + image + "|" + targetFile,
                Lines = new List<string>
                {
                    "Sysmon [" + (isBlockEvent ? "Critical" : rule.Severity) + "]: " + headline,
                    "Dropped PE: " + targetFile,
                    "By Process: " + image + " (PID: " + pid + ")"
                }
            });
        }

        private static void EvaluateFileShredding(
            SysmonEventData evt,
            FileShreddingRuleConfig rule,
            List<SysmonAlertMatch> matches)
        {
            if (rule == null || !rule.Enabled) return;

            string image = evt.Get("Image");
            string pid = evt.Get("ProcessId");
            string targetFile = evt.Get("TargetFilename");

            if (MatchesAnyProcess(image, rule.ExcludedProcesses)) return;

            matches.Add(new SysmonAlertMatch
            {
                RuleName = SysmonRuleNames.FileShreddingBlocked,
                EventId = 28,
                Severity = rule.Severity,
                Title = "Sysmon [Event 28]: File Shredding Blocked (" + SafeFileName(image) + ")",
                Reason = "Sysmon blocked file shredding attempt on " + targetFile,
                PrimaryProcessPath = image,
                PrimaryProcessId = pid,
                FilePathForVt = image,
                DedupeKey = SysmonRuleNames.FileShreddingBlocked + "|" + image + "|" + targetFile,
                Lines = new List<string>
                {
                    "Sysmon [" + rule.Severity + "]: File Shredding / Wiper Blocked!",
                    "Process: " + image + " (PID: " + pid + ")",
                    "Target: " + targetFile
                }
            });
        }

        private static bool IsInCooldown(string dedupeKey, int cooldownSeconds)
        {
            if (cooldownSeconds <= 0 || string.IsNullOrEmpty(dedupeKey))
            {
                return false;
            }

            DateTime now = DateTime.UtcNow;
            lock (_cooldownLock)
            {
                DateTime lastSeen;
                if (_cooldownCache.TryGetValue(dedupeKey, out lastSeen))
                {
                    if ((now - lastSeen).TotalSeconds < cooldownSeconds)
                    {
                        return true;
                    }
                }

                if (_cooldownCache.Count > 2000)
                {
                    _cooldownCache.Clear();
                }

                _cooldownCache[dedupeKey] = now;
                return false;
            }
        }

        private static bool IsMicrosoftSignedCached(string filePath)
        {
            if (string.IsNullOrWhiteSpace(filePath))
            {
                return false;
            }

            string key = filePath.Trim();
            lock (_sigCacheLock)
            {
                bool cached;
                if (_microsoftSignedCache.TryGetValue(key, out cached))
                {
                    return cached;
                }
            }

            string signer;
            bool signed = AuthenticodeVerifier.IsSignedByMicrosoft(key, out signer);

            lock (_sigCacheLock)
            {
                if (_microsoftSignedCache.Count > 1000)
                {
                    _microsoftSignedCache.Clear();
                }
                _microsoftSignedCache[key] = signed;
            }

            return signed;
        }

        public static double CalculateShannonEntropy(string input)
        {
            if (string.IsNullOrEmpty(input))
            {
                return 0.0;
            }

            Dictionary<char, int> counts = new Dictionary<char, int>();
            foreach (char c in input)
            {
                int current;
                counts.TryGetValue(c, out current);
                counts[c] = current + 1;
            }

            double entropy = 0.0;
            double len = input.Length;
            foreach (int count in counts.Values)
            {
                double p = count / len;
                entropy -= p * Math.Log(p, 2.0);
            }
            return entropy;
        }

        public static bool IsPrivateOrLocalIp(string ipString)
        {
            if (string.IsNullOrWhiteSpace(ipString)) return true;
            IPAddress ip;
            if (!IPAddress.TryParse(ipString.Trim(), out ip))
            {
                return false;
            }

            if (IPAddress.IsLoopback(ip)) return true;

            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                byte[] b = ip.GetAddressBytes();
                if (b[0] == 10) return true;
                if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
                if (b[0] == 192 && b[1] == 168) return true;
                if (b[0] == 169 && b[1] == 254) return true;
                if (b[0] == 127) return true;
                if (b[0] == 0) return true;
                return false;
            }

            if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                if (ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast) return true;
                byte[] b = ip.GetAddressBytes();
                // Unique local IPv6 (fc00::/7)
                if ((b[0] & 0xFE) == 0xFC) return true;
            }

            return false;
        }

        public static bool MatchesAnyProcess(string fullPathOrName, IList<string> patterns)
        {
            if (string.IsNullOrWhiteSpace(fullPathOrName) || patterns == null || patterns.Count == 0)
            {
                return false;
            }

            string trimmed = fullPathOrName.Trim();
            string fileName = SafeFileName(trimmed);

            foreach (string rawPattern in patterns)
            {
                if (string.IsNullOrWhiteSpace(rawPattern)) continue;
                string pattern = rawPattern.Trim();

                if (pattern.IndexOf('*') >= 0 || pattern.IndexOf('?') >= 0)
                {
                    if (WildcardMatch(trimmed, pattern) || WildcardMatch(fileName, pattern))
                    {
                        return true;
                    }
                }
                else if (pattern.IndexOf('\\') >= 0 || pattern.IndexOf('/') >= 0)
                {
                    if (string.Equals(trimmed, pattern, StringComparison.OrdinalIgnoreCase) ||
                        trimmed.EndsWith(pattern, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
                else
                {
                    if (string.Equals(fileName, pattern, StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(trimmed, pattern, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
            }

            return false;
        }

        public static bool MatchesAnyPattern(string value, IList<string> patterns)
        {
            string matched;
            return TryMatchAnyPattern(value, patterns, out matched);
        }

        public static bool TryMatchAnyPattern(string value, IList<string> patterns, out string matchedPattern)
        {
            matchedPattern = null;
            if (string.IsNullOrWhiteSpace(value) || patterns == null || patterns.Count == 0)
            {
                return false;
            }

            foreach (string rawPattern in patterns)
            {
                if (string.IsNullOrWhiteSpace(rawPattern)) continue;
                string pattern = rawPattern.Trim();

                if (pattern.IndexOf('*') >= 0 || pattern.IndexOf('?') >= 0)
                {
                    if (WildcardContainsMatch(value, pattern))
                    {
                        matchedPattern = pattern;
                        return true;
                    }
                }
                else if (value.IndexOf(pattern, StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    matchedPattern = pattern;
                    return true;
                }
            }

            return false;
        }

        private static bool HasAnyPrefix(string queryName, IList<string> prefixes)
        {
            if (string.IsNullOrWhiteSpace(queryName) || prefixes == null || prefixes.Count == 0)
            {
                return false;
            }
            string q = queryName.Trim();
            foreach (string p in prefixes)
            {
                if (!string.IsNullOrWhiteSpace(p) && q.StartsWith(p.Trim(), StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }

        private static bool IsDomainMatch(string queryName, IList<string> domains)
        {
            string matched;
            return TryMatchDomain(queryName, domains, out matched);
        }

        private static bool TryMatchDomain(string queryName, IList<string> domains, out string matchedDomain)
        {
            matchedDomain = null;
            if (string.IsNullOrWhiteSpace(queryName) || domains == null || domains.Count == 0)
            {
                return false;
            }

            string q = queryName.Trim().TrimEnd('.');
            foreach (string raw in domains)
            {
                if (string.IsNullOrWhiteSpace(raw)) continue;
                string d = raw.Trim().TrimEnd('.');
                if (string.Equals(q, d, StringComparison.OrdinalIgnoreCase) ||
                    q.EndsWith("." + d, StringComparison.OrdinalIgnoreCase))
                {
                    matchedDomain = d;
                    return true;
                }
            }
            return false;
        }

        private static bool WildcardMatch(string input, string pattern)
        {
            try
            {
                string regexPattern = "^" + Regex.Escape(pattern).Replace(@"\*", ".*").Replace(@"\?", ".") + "$";
                return Regex.IsMatch(input, regexPattern, RegexOptions.IgnoreCase);
            }
            catch
            {
                return false;
            }
        }

        private static bool WildcardContainsMatch(string input, string pattern)
        {
            try
            {
                string regexPattern = Regex.Escape(pattern).Replace(@"\*", ".*").Replace(@"\?", ".");
                return Regex.IsMatch(input, regexPattern, RegexOptions.IgnoreCase);
            }
            catch
            {
                return false;
            }
        }

        private static bool ContainsIgnoreCase(IList<string> list, string value)
        {
            if (list == null || string.IsNullOrEmpty(value)) return false;
            foreach (string item in list)
            {
                if (string.Equals(item, value, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }

        private static bool TryParseHexUint(string text, out uint result)
        {
            result = 0;
            if (string.IsNullOrWhiteSpace(text)) return false;
            string s = text.Trim();
            if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            {
                return uint.TryParse(s.Substring(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out result);
            }
            return uint.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out result);
        }

        private static bool TryParseSysmonUtc(string text, out DateTime dt)
        {
            dt = DateTime.MinValue;
            if (string.IsNullOrWhiteSpace(text)) return false;
            string[] formats = new[]
            {
                "yyyy-MM-dd HH:mm:ss.fff",
                "yyyy-MM-dd HH:mm:ss",
                "yyyy-MM-ddTHH:mm:ss.fffZ",
                "yyyy-MM-ddTHH:mm:ssZ"
            };
            return DateTime.TryParseExact(text.Trim(), formats, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out dt) ||
                   DateTime.TryParse(text.Trim(), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out dt);
        }

        private static string SafeFileName(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return "";
            try
            {
                return Path.GetFileName(path.Trim('"'));
            }
            catch
            {
                int idx = path.LastIndexOf('\\');
                return idx >= 0 ? path.Substring(idx + 1) : path;
            }
        }

        private static string SafeExtension(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return "";
            try
            {
                return Path.GetExtension(path.Trim('"')) ?? "";
            }
            catch
            {
                return "";
            }
        }

        private static string Truncate(string text, int maxLen)
        {
            if (string.IsNullOrEmpty(text) || text.Length <= maxLen) return text ?? "";
            return text.Substring(0, maxLen - 3) + "...";
        }

        public static bool RunSelfTests()
        {
            Helper.WriteToLog("Running Sysmon turn-key TP/FP detection, tuning & config-audit self-test suite...", "TEST");
            int passed = 0;
            int failed = 0;

            Action<string, bool> assert = (name, cond) =>
            {
                if (cond)
                {
                    passed++;
                    Helper.WriteToLog("  [PASS] " + name, "OUTPUT");
                }
                else
                {
                    failed++;
                    Helper.WriteToLog("  [FAIL] " + name, "ERROR");
                }
            };

            SysmonTuningConfig cfg = SysmonTuningConfig.CreateDefault("Balanced");
            Func<string, bool> fakeSigned = path => path != null && path.IndexOf(@"\Windows\System32\", StringComparison.OrdinalIgnoreCase) >= 0;

            // --- 1. Event ID 1 (ProcessCreation): TP & FP ---
            var e1Tp = SysmonEventData.ParseXml(
                "<Event><System><EventID>1</EventID></System><EventData>" +
                "<Data Name='Image'>C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>" +
                "<Data Name='ParentImage'>C:\\Program Files\\Microsoft Office\\WINWORD.EXE</Data>" +
                "<Data Name='CommandLine'>powershell.exe -enc SQBFAFgA</Data>" +
                "<Data Name='ProcessId'>4444</Data><Data Name='User'>PC\\Alice</Data></EventData></Event>");
            var e1Fp = SysmonEventData.ParseXml(
                "<Event><System><EventID>1</EventID></System><EventData>" +
                "<Data Name='Image'>C:\\Program Files\\FFmpeg\\ffmpeg.exe</Data>" +
                "<Data Name='ParentImage'>C:\\Windows\\explorer.exe</Data>" +
                "<Data Name='CommandLine'>ffmpeg.exe -i input.mp4 -encode libx264 out.mp4</Data>" +
                "<Data Name='ProcessId'>4445</Data><Data Name='User'>PC\\Alice</Data></EventData></Event>");
            assert("[TP] Event 1 (Word -> encoded PowerShell alerts)", EvaluateEvent(e1Tp, cfg, false, fakeSigned).Count == 1);
            assert("[FP] Event 1 (Benign ffmpeg -encode stays silent)", EvaluateEvent(e1Fp, cfg, false, fakeSigned).Count == 0);

            // --- 2. Event ID 2 (Timestomping): TP & FP ---
            var e2Tp = SysmonEventData.ParseXml(
                "<Event><System><EventID>2</EventID></System><EventData>" +
                "<Data Name='Image'>C:\\Temp\\stomp.exe</Data>" +
                "<Data Name='TargetFilename'>C:\\Users\\Public\\payload.exe</Data>" +
                "<Data Name='CreationUtcTime'>2019-01-01 00:00:00.000</Data>" +
                "<Data Name='PreviousCreationUtcTime'>2026-12-01 12:00:00.000</Data>" +
                "<Data Name='ProcessId'>1111</Data></EventData></Event>");
            var e2Fp = SysmonEventData.ParseXml(
                "<Event><System><EventID>2</EventID></System><EventData>" +
                "<Data Name='Image'>C:\\Program Files\\CustomUnzip\\unzip.exe</Data>" +
                "<Data Name='TargetFilename'>C:\\Users\\Alice\\Downloads\\project\\tool.exe</Data>" +
                "<Data Name='CreationUtcTime'>2021-05-01 00:00:00.000</Data>" +
                "<Data Name='PreviousCreationUtcTime'>2026-12-01 12:00:00.000</Data>" +
                "<Data Name='ProcessId'>1112</Data></EventData></Event>");
            assert("[TP] Event 2 (Timestomping in Public/System path alerts)", EvaluateEvent(e2Tp, cfg, false, fakeSigned).Count == 1);
            assert("[FP] Event 2 (Unzipping old file into Downloads stays silent)", EvaluateEvent(e2Fp, cfg, false, fakeSigned).Count == 0);

            // --- 3. Event ID 3 (NetworkConnect): TP & FP ---
            var e3Tp = SysmonEventData.ParseXml(
                "<Event><System><EventID>3</EventID></System><EventData>" +
                "<Data Name='Image'>C:\\Windows\\System32\\certutil.exe</Data>" +
                "<Data Name='Initiated'>true</Data><Data Name='DestinationIp'>198.51.100.42</Data>" +
                "<Data Name='DestinationHostname'>evil.example.org</Data>" +
                "<Data Name='DestinationPort'>443</Data><Data Name='ProcessId'>2222</Data></EventData></Event>");
            var e3FpPrivate = SysmonEventData.ParseXml(
                "<Event><System><EventID>3</EventID></System><EventData>" +
                "<Data Name='Image'>C:\\Windows\\System32\\certutil.exe</Data>" +
                "<Data Name='Initiated'>true</Data><Data Name='DestinationIp'>192.168.1.50</Data>" +
                "<Data Name='DestinationPort'>443</Data><Data Name='ProcessId'>2222</Data></EventData></Event>");
            var e3FpCrl = SysmonEventData.ParseXml(
                "<Event><System><EventID>3</EventID></System><EventData>" +
                "<Data Name='Image'>C:\\Windows\\System32\\certutil.exe</Data>" +
                "<Data Name='Initiated'>true</Data><Data Name='DestinationIp'>20.190.151.10</Data>" +
                "<Data Name='DestinationHostname'>crl.microsoft.com</Data>" +
                "<Data Name='DestinationPort'>80</Data><Data Name='ProcessId'>2223</Data></EventData></Event>");
            assert("[TP] Event 3 (LOLBin external connection alerts)", EvaluateEvent(e3Tp, cfg, false, fakeSigned).Count == 1);
            assert("[FP] Event 3 (Private LAN IP stays silent)", EvaluateEvent(e3FpPrivate, cfg, false, fakeSigned).Count == 0);
            assert("[FP] Event 3 (certutil CRL check to crl.microsoft.com stays silent)", EvaluateEvent(e3FpCrl, cfg, false, fakeSigned).Count == 0);

            // --- 4. Event IDs 4 & 16 (Sysmon Tampering): TP & FP ---
            var e4Tp = SysmonEventData.ParseXml("<Event><System><EventID>4</EventID></System><EventData><Data Name='State'>Stopped</Data><Data Name='Version'>15.15</Data></EventData></Event>");
            var e4Fp = SysmonEventData.ParseXml("<Event><System><EventID>4</EventID></System><EventData><Data Name='State'>Started</Data><Data Name='Version'>15.15</Data></EventData></Event>");
            var e16Tp = SysmonEventData.ParseXml("<Event><System><EventID>16</EventID></System><EventData><Data Name='Configuration'>C:\\temp\\empty.xml</Data><Data Name='ConfigurationFileHash'>SHA256=ABC</Data></EventData></Event>");
            assert("[TP] Event 4 (Sysmon service stopped alerts)", EvaluateEvent(e4Tp, cfg, false, fakeSigned).Count == 1);
            assert("[FP] Event 4 (Normal Sysmon service start stays silent)", EvaluateEvent(e4Fp, cfg, false, fakeSigned).Count == 0);
            assert("[TP] Event 16 (Sysmon config modified alerts)", EvaluateEvent(e16Tp, cfg, false, fakeSigned).Count == 1);

            // --- 5. Event ID 6 (BYOVD DriverLoad): TP & FP ---
            var e6Tp = SysmonEventData.ParseXml(
                "<Event><System><EventID>6</EventID></System><EventData>" +
                "<Data Name='ImageLoaded'>C:\\Users\\Public\\RTCore64.sys</Data>" +
                "<Data Name='Signed'>true</Data><Data Name='SignatureStatus'>Valid</Data>" +
                "<Data Name='Hashes'>SHA256=01AA278B07B58DC46C84BD0B1B5C8E9EE4E62EA0BF7A695862444AF32E87F1FD</Data></EventData></Event>");
            var e6Fp = SysmonEventData.ParseXml(
                "<Event><System><EventID>6</EventID></System><EventData>" +
                "<Data Name='ImageLoaded'>C:\\Windows\\System32\\drivers\\ntfs.sys</Data>" +
                "<Data Name='Signed'>true</Data><Data Name='SignatureStatus'>Valid</Data>" +
                "<Data Name='Signature'>Microsoft Windows</Data></EventData></Event>");
            assert("[TP] Event 6 (BYOVD driver RTCore64.sys alerts)", EvaluateEvent(e6Tp, cfg, false, fakeSigned).Count == 1);
            assert("[FP] Event 6 (Signed Windows System32 driver stays silent)", EvaluateEvent(e6Fp, cfg, false, fakeSigned).Count == 0);

            // --- 6. Event ID 7 (DLL Sideloading & Unmanaged .NET): TP & FP ---
            var e7SideTp = SysmonEventData.ParseXml(
                "<Event><System><EventID>7</EventID></System><EventData>" +
                "<Data Name='Image'>C:\\Windows\\System32\\dism.exe</Data>" +
                "<Data Name='ImageLoaded'>C:\\Users\\Alice\\AppData\\Local\\Temp\\dismcore.dll</Data>" +
                "<Data Name='Signed'>false</Data><Data Name='SignatureStatus'>Unavailable</Data><Data Name='ProcessId'>3333</Data></EventData></Event>");
            var e7SideFp = SysmonEventData.ParseXml(
                "<Event><System><EventID>7</EventID></System><EventData>" +
                "<Data Name='Image'>C:\\Program Files\\ThirdPartyApp\\app.exe</Data>" +
                "<Data Name='ImageLoaded'>C:\\Users\\Alice\\AppData\\Local\\ThirdPartyApp\\plugin.dll</Data>" +
                "<Data Name='Signed'>false</Data><Data Name='SignatureStatus'>Unavailable</Data><Data Name='ProcessId'>3335</Data></EventData></Event>");
            var e7ClrTp = SysmonEventData.ParseXml(
                "<Event><System><EventID>7</EventID></System><EventData>" +
                "<Data Name='Image'>C:\\Windows\\System32\\rundll32.exe</Data>" +
                "<Data Name='ImageLoaded'>C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\clr.dll</Data>" +
                "<Data Name='Signed'>true</Data><Data Name='SignatureStatus'>Valid</Data><Data Name='ProcessId'>3334</Data></EventData></Event>");
            var e7ClrFp = SysmonEventData.ParseXml(
                "<Event><System><EventID>7</EventID></System><EventData>" +
                "<Data Name='Image'>C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>" +
                "<Data Name='ImageLoaded'>C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\clr.dll</Data>" +
                "<Data Name='Signed'>true</Data><Data Name='SignatureStatus'>Valid</Data><Data Name='ProcessId'>3336</Data></EventData></Event>");
            assert("[TP] Event 7 (Windows System32 binary sideloading unsigned AppData DLL alerts)", EvaluateEvent(e7SideTp, cfg, false, fakeSigned).Count == 1);
            assert("[FP] Event 7 (3rd-party Program Files app loading AppData plugin stays silent)", EvaluateEvent(e7SideFp, cfg, false, fakeSigned).Count == 0);
            assert("[TP] Event 7 (Unmanaged .NET clr.dll in rundll32.exe alerts)", EvaluateEvent(e7ClrTp, cfg, false, fakeSigned).Count == 1);
            assert("[FP] Event 7 (Normal PowerShell loading clr.dll stays silent)", EvaluateEvent(e7ClrFp, cfg, false, fakeSigned).Count == 0);

            // --- 7. Event ID 8 (CreateRemoteThread): TP & FP ---
            var e8Tp = SysmonEventData.ParseXml(
                "<Event><System><EventID>8</EventID></System><EventData>" +
                "<Data Name='SourceImage'>C:\\Users\\Public\\loader.exe</Data><Data Name='SourceProcessId'>5001</Data>" +
                "<Data Name='TargetImage'>C:\\Windows\\explorer.exe</Data><Data Name='TargetProcessId'>2000</Data>" +
                "<Data Name='StartFunction'>LoadLibraryA</Data></EventData></Event>");
            var e8Fp = SysmonEventData.ParseXml(
                "<Event><System><EventID>8</EventID></System><EventData>" +
                "<Data Name='SourceImage'>C:\\Program Files (x86)\\Steam\\GameOverlayUI.exe</Data><Data Name='SourceProcessId'>5050</Data>" +
                "<Data Name='TargetImage'>C:\\Games\\MyGame\\game.exe</Data><Data Name='TargetProcessId'>2050</Data>" +
                "<Data Name='StartFunction'>LoadLibraryW</Data></EventData></Event>");
            assert("[TP] Event 8 (Remote thread injection into explorer.exe alerts)", EvaluateEvent(e8Tp, cfg, false, fakeSigned).Count == 1);
            assert("[FP] Event 8 (Game overlay injecting into game.exe stays silent)", EvaluateEvent(e8Fp, cfg, false, fakeSigned).Count == 0);

            // --- 8. Event ID 9 (RawAccessRead): TP & FP ---
            var e9Tp = SysmonEventData.ParseXml(
                "<Event><System><EventID>9</EventID></System><EventData>" +
                "<Data Name='Image'>C:\\Users\\Public\\dumper.exe</Data><Data Name='ProcessId'>5002</Data>" +
                "<Data Name='Device'>\\Device\\HarddiskVolume2</Data></EventData></Event>");
            var e9Fp = SysmonEventData.ParseXml(
                "<Event><System><EventID>9</EventID></System><EventData>" +
                "<Data Name='Image'>C:\\Windows\\System32\\fsutil.exe</Data><Data Name='ProcessId'>5002</Data>" +
                "<Data Name='Device'>\\Device\\HarddiskVolume2</Data></EventData></Event>");
            assert("[TP] Event 9 (Unsigned RawAccessRead alerts)", EvaluateEvent(e9Tp, cfg, false, fakeSigned).Count == 1);
            assert("[FP] Event 9 (Microsoft-signed System32 RawAccessRead stays silent)", EvaluateEvent(e9Fp, cfg, false, fakeSigned).Count == 0);

            // --- 9. Event ID 10 (LSASS Memory Access): TP & FP ---
            var e10Tp = SysmonEventData.ParseXml(
                "<Event><System><EventID>10</EventID></System><EventData>" +
                "<Data Name='SourceImage'>C:\\Temp\\mimi.exe</Data><Data Name='SourceProcessId'>5003</Data>" +
                "<Data Name='TargetImage'>C:\\Windows\\system32\\lsass.exe</Data>" +
                "<Data Name='GrantedAccess'>0x1010</Data><Data Name='CallTrace'>C:\\Windows\\SYSTEM32\\dbghelp.dll+1234</Data></EventData></Event>");
            var e10Fp = SysmonEventData.ParseXml(
                "<Event><System><EventID>10</EventID></System><EventData>" +
                "<Data Name='SourceImage'>C:\\Program Files (x86)\\Steam\\steam.exe</Data><Data Name='SourceProcessId'>5099</Data>" +
                "<Data Name='TargetImage'>C:\\Windows\\system32\\lsass.exe</Data>" +
                "<Data Name='GrantedAccess'>0x1000</Data><Data Name='CallTrace'>C:\\Windows\\SYSTEM32\\ntdll.dll+999|UNKNOWN(00007FF)</Data></EventData></Event>");
            assert("[TP] Event 10 (LSASS VM_READ + dbghelp.dll alerts)", EvaluateEvent(e10Tp, cfg, false, fakeSigned).Count == 1);
            assert("[FP] Event 10 (Benign 0x1000 query with UNKNOWN CallTrace stays silent)", EvaluateEvent(e10Fp, cfg, false, fakeSigned).Count == 0);

            // --- 10. Event ID 13 (Registry Persistence): TP (IFEO + evil Run) & FP (benign Steam Run) ---
            var e13IfeoTp = SysmonEventData.ParseXml(
                "<Event><System><EventID>13</EventID></System><EventData>" +
                "<Data Name='EventType'>SetValue</Data><Data Name='Image'>C:\\Temp\\dropper.exe</Data><Data Name='ProcessId'>5004</Data>" +
                "<Data Name='TargetObject'>HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe\\Debugger</Data>" +
                "<Data Name='Details'>C:\\Windows\\System32\\cmd.exe</Data></EventData></Event>");
            var e13RunTp = SysmonEventData.ParseXml(
                "<Event><System><EventID>13</EventID></System><EventData>" +
                "<Data Name='EventType'>SetValue</Data><Data Name='Image'>C:\\Users\\Public\\stage.exe</Data><Data Name='ProcessId'>5004</Data>" +
                "<Data Name='TargetObject'>HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater</Data>" +
                "<Data Name='Details'>powershell.exe -w hidden -enc SQBFAFgA</Data></EventData></Event>");
            var e13RunFp = SysmonEventData.ParseXml(
                "<Event><System><EventID>13</EventID></System><EventData>" +
                "<Data Name='EventType'>SetValue</Data><Data Name='Image'>C:\\Program Files (x86)\\Steam\\steam.exe</Data><Data Name='ProcessId'>5004</Data>" +
                "<Data Name='TargetObject'>HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Steam</Data>" +
                "<Data Name='Details'>\"C:\\Program Files (x86)\\Steam\\steam.exe\" -silent</Data></EventData></Event>");
            assert("[TP] Event 13 (IFEO Debugger persistence alerts)", EvaluateEvent(e13IfeoTp, cfg, false, fakeSigned).Count == 1);
            assert("[TP] Event 13 (Malicious PowerShell Run key alerts)", EvaluateEvent(e13RunTp, cfg, false, fakeSigned).Count == 1);
            assert("[FP] Event 13 (Benign Steam Run key stays silent)", EvaluateEvent(e13RunFp, cfg, false, fakeSigned).Count == 0);

            // --- 11. Event ID 15 (ADS & Zone.Identifier): TP & FP ---
            var e15AdsTp = SysmonEventData.ParseXml(
                "<Event><System><EventID>15</EventID></System><EventData>" +
                "<Data Name='Image'>C:\\Windows\\System32\\cmd.exe</Data><Data Name='ProcessId'>5005</Data>" +
                "<Data Name='TargetFilename'>C:\\Users\\Public\\notes.txt:hidden.exe</Data></EventData></Event>");
            var e15MotwTp = SysmonEventData.ParseXml(
                "<Event><System><EventID>15</EventID></System><EventData>" +
                "<Data Name='Image'>C:\\Program Files\\Chrome\\chrome.exe</Data><Data Name='ProcessId'>5006</Data>" +
                "<Data Name='TargetFilename'>C:\\Users\\Alice\\Downloads\\update.exe:Zone.Identifier</Data>" +
                "<Data Name='Contents'>[ZoneTransfer]\nZoneId=3\nHostUrl=https://pastebin.com/raw/abc123</Data></EventData></Event>");
            var e15MotwFp = SysmonEventData.ParseXml(
                "<Event><System><EventID>15</EventID></System><EventData>" +
                "<Data Name='Image'>C:\\Program Files\\Chrome\\chrome.exe</Data><Data Name='ProcessId'>5006</Data>" +
                "<Data Name='TargetFilename'>C:\\Users\\Alice\\Downloads\\meme.png:Zone.Identifier</Data>" +
                "<Data Name='Contents'>[ZoneTransfer]\nZoneId=3\nHostUrl=https://cdn.discordapp.com/attachments/123/meme.png</Data></EventData></Event>");
            assert("[TP] Event 15 (Hidden NTFS ADS alerts)", EvaluateEvent(e15AdsTp, cfg, false, fakeSigned).Count == 1);
            assert("[TP] Event 15 (Risky .exe download from pastebin alerts)", EvaluateEvent(e15MotwTp, cfg, false, fakeSigned).Count == 1);
            assert("[FP] Event 15 (Normal .png image download from Discord stays silent)", EvaluateEvent(e15MotwFp, cfg, false, fakeSigned).Count == 0);

            // --- 12. Event IDs 17 & 18 (Named Pipes): TP & FP ---
            var e17Tp = SysmonEventData.ParseXml(
                "<Event><System><EventID>17</EventID></System><EventData>" +
                "<Data Name='Image'>C:\\Users\\Public\\beacon.exe</Data><Data Name='ProcessId'>5007</Data>" +
                "<Data Name='PipeName'>\\msagent_9a8b7c</Data></EventData></Event>");
            var e18SpoofTp = SysmonEventData.ParseXml(
                "<Event><System><EventID>18</EventID></System><EventData>" +
                "<Data Name='Image'>C:\\Windows\\System32\\rundll32.exe</Data><Data Name='ProcessId'>5008</Data>" +
                "<Data Name='PipeName'>\\mojo.5688.8052.183894939787088877</Data></EventData></Event>");
            var e18ElectronFp = SysmonEventData.ParseXml(
                "<Event><System><EventID>18</EventID></System><EventData>" +
                "<Data Name='Image'>C:\\Users\\Alice\\AppData\\Local\\Programs\\Notion\\Notion.exe</Data><Data Name='ProcessId'>5008</Data>" +
                "<Data Name='PipeName'>\\mojo.5688.8052.99999999</Data></EventData></Event>");
            assert("[TP] Event 17 (Cobalt Strike default pipe alerts)", EvaluateEvent(e17Tp, cfg, false, fakeSigned).Count == 1);
            assert("[TP] Event 18 (System32 rundll32 mojo pipe spoof alerts)", EvaluateEvent(e18SpoofTp, cfg, false, fakeSigned).Count == 1);
            assert("[FP] Event 18 (Unlisted Electron app Notion.exe mojo pipe stays silent)", EvaluateEvent(e18ElectronFp, cfg, false, fakeSigned).Count == 0);

            // --- 13. Event IDs 19/20 (WMI Persistence): TP & FP ---
            var e20Tp = SysmonEventData.ParseXml(
                "<Event><System><EventID>20</EventID></System><EventData>" +
                "<Data Name='Name'>EvilUpdater</Data><Data Name='Destination'>powershell.exe -enc AAA</Data>" +
                "<Data Name='User'>PC\\Alice</Data></EventData></Event>");
            var e19Fp = SysmonEventData.ParseXml(
                "<Event><System><EventID>19</EventID></System><EventData>" +
                "<Data Name='Name'>SCM Event Log Filter</Data><Data Name='Query'>SELECT * FROM MSFT_SCMEventLogEvent</Data>" +
                "<Data Name='User'>NT AUTHORITY\\SYSTEM</Data></EventData></Event>");
            assert("[TP] Event 20 (WMI Consumer persistence alerts)", EvaluateEvent(e20Tp, cfg, false, fakeSigned).Count == 1);
            assert("[FP] Event 19 (Built-in SCM Event Log Filter stays silent)", EvaluateEvent(e19Fp, cfg, false, fakeSigned).Count == 0);

            // --- 14. Event ID 22 (DNS Query): TP & FP ---
            var e22LolTp = SysmonEventData.ParseXml(
                "<Event><System><EventID>22</EventID></System><EventData>" +
                "<Data Name='Image'>C:\\Windows\\System32\\certutil.exe</Data><Data Name='ProcessId'>5009</Data>" +
                "<Data Name='QueryName'>evil-staging.example.org</Data></EventData></Event>");
            var e22TunTp = SysmonEventData.ParseXml(
                "<Event><System><EventID>22</EventID></System><EventData>" +
                "<Data Name='Image'>C:\\Users\\Public\\agent.exe</Data><Data Name='ProcessId'>5010</Data>" +
                "<Data Name='QueryName'>a9f8x2c7k1b4d6q3z8e2m1w9p5v7r0t4.exfil.example.net</Data></EventData></Event>");
            var e22OcspFp = SysmonEventData.ParseXml(
                "<Event><System><EventID>22</EventID></System><EventData>" +
                "<Data Name='Image'>C:\\Windows\\System32\\certutil.exe</Data><Data Name='ProcessId'>5009</Data>" +
                "<Data Name='QueryName'>ocsp.example-ca.com</Data></EventData></Event>");
            var e22CdnFp = SysmonEventData.ParseXml(
                "<Event><System><EventID>22</EventID></System><EventData>" +
                "<Data Name='Image'>C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe</Data><Data Name='ProcessId'>5010</Data>" +
                "<Data Name='QueryName'>d1a2b3c4d5e6f7g8h9i0j1k2l3m4n5o6.cloudfront.net</Data></EventData></Event>");
            assert("[TP] Event 22 (LOLBin certutil DNS lookup alerts)", EvaluateEvent(e22LolTp, cfg, false, fakeSigned).Count == 1);
            assert("[TP] Event 22 (High-entropy DNS tunneling alerts)", EvaluateEvent(e22TunTp, cfg, false, fakeSigned).Count == 1);
            assert("[FP] Event 22 (OCSP certificate prefix lookup stays silent)", EvaluateEvent(e22OcspFp, cfg, false, fakeSigned).Count == 0);
            assert("[FP] Event 22 (Long CDN CloudFront lookup stays silent)", EvaluateEvent(e22CdnFp, cfg, false, fakeSigned).Count == 0);

            // --- 15. Event IDs 23/26 (File Deletion): TP & FP ---
            var e23Tp = SysmonEventData.ParseXml(
                "<Event><System><EventID>23</EventID></System><EventData>" +
                "<Data Name='Image'>C:\\Windows\\System32\\cmd.exe</Data><Data Name='ProcessId'>5011</Data>" +
                "<Data Name='TargetFilename'>C:\\Windows\\Prefetch\\MIMIKATZ.EXE-1234ABCD.pf</Data></EventData></Event>");
            var e26Fp = SysmonEventData.ParseXml(
                "<Event><System><EventID>26</EventID></System><EventData>" +
                "<Data Name='Image'>C:\\Program Files\\App\\updater.exe</Data><Data Name='ProcessId'>5011</Data>" +
                "<Data Name='TargetFilename'>C:\\Windows\\Temp\\installer_123.exe</Data></EventData></Event>");
            assert("[TP] Event 23 (Prefetch anti-forensics deletion alerts)", EvaluateEvent(e23Tp, cfg, false, fakeSigned).Count == 1);
            assert("[FP] Event 26 (Normal Windows\\Temp cleanup stays silent)", EvaluateEvent(e26Fp, cfg, false, fakeSigned).Count == 0);

            // --- 16. Event ID 25 (Process Tampering): TP ---
            var e25Tp = SysmonEventData.ParseXml(
                "<Event><System><EventID>25</EventID></System><EventData>" +
                "<Data Name='Image'>C:\\Windows\\System32\\svchost.exe</Data><Data Name='ProcessId'>5012</Data>" +
                "<Data Name='Type'>Image is replaced</Data></EventData></Event>");
            assert("[TP] Event 25 (Process hollowing / tampering alerts)", EvaluateEvent(e25Tp, cfg, false, fakeSigned).Count == 1);

            // --- 17. Event IDs 27, 28, 29 (Executable Block/Drop & File Shredding): TP & FP ---
            var e27Tp = SysmonEventData.ParseXml(
                "<Event><System><EventID>27</EventID></System><EventData>" +
                "<Data Name='Image'>C:\\Windows\\System32\\w3wp.exe</Data><Data Name='ProcessId'>5013</Data>" +
                "<Data Name='TargetFilename'>C:\\inetpub\\wwwroot\\shell.exe</Data></EventData></Event>");
            var e28Tp = SysmonEventData.ParseXml(
                "<Event><System><EventID>28</EventID></System><EventData>" +
                "<Data Name='Image'>C:\\Temp\\sdelete64.exe</Data><Data Name='ProcessId'>5014</Data>" +
                "<Data Name='TargetFilename'>C:\\Users\\Alice\\Documents\\report.docx</Data></EventData></Event>");
            var e29Tp = SysmonEventData.ParseXml(
                "<Event><System><EventID>29</EventID></System><EventData>" +
                "<Data Name='Image'>C:\\Users\\Public\\dropper.exe</Data><Data Name='ProcessId'>5015</Data>" +
                "<Data Name='TargetFilename'>C:\\Users\\Public\\stage2.exe</Data></EventData></Event>");
            var e29Fp = SysmonEventData.ParseXml(
                "<Event><System><EventID>29</EventID></System><EventData>" +
                "<Data Name='Image'>C:\\Users\\Alice\\AppData\\Local\\Discord\\Update.exe</Data><Data Name='ProcessId'>5015</Data>" +
                "<Data Name='TargetFilename'>C:\\Users\\Alice\\AppData\\Local\\Temp\\discord_update.exe</Data></EventData></Event>");
            assert("[TP] Event 27 (FileBlockExecutable alerts)", EvaluateEvent(e27Tp, cfg, false, fakeSigned).Count == 1);
            assert("[TP] Event 28 (FileBlockShredding alerts)", EvaluateEvent(e28Tp, cfg, false, fakeSigned).Count == 1);
            assert("[TP] Event 29 (PE dropped in Users\\Public alerts)", EvaluateEvent(e29Tp, cfg, false, fakeSigned).Count == 1);
            assert("[FP] Event 29 (Auto-updater dropping PE in AppData\\Local\\Temp stays silent)", EvaluateEvent(e29Fp, cfg, false, fakeSigned).Count == 0);

            // --- 18. Tuning controls: Exclusion, Disable, Cooldown, Profiles, JSON BOM round-trip ---
            cfg.LsassMemoryAccess.ExcludedProcesses.Add("mimi.exe");
            assert("Tuning: Per-rule ExcludedProcesses suppresses LSASS alert", EvaluateEvent(e10Tp, cfg, false, fakeSigned).Count == 0);
            cfg.LsassMemoryAccess.ExcludedProcesses.Remove("mimi.exe");

            cfg.ProcessTampering.Enabled = false;
            assert("Tuning: Disabling rule suppresses Event 25", EvaluateEvent(e25Tp, cfg, false, fakeSigned).Count == 0);
            cfg.ProcessTampering.Enabled = true;

            ClearCooldownCache();
            assert("Tuning: Cooldown allows first alert", EvaluateEvent(e25Tp, cfg, true, fakeSigned).Count == 1);
            assert("Tuning: Cooldown suppresses duplicate alert within window", EvaluateEvent(e25Tp, cfg, true, fakeSigned).Count == 0);

            cfg.ApplyProfilePreset("Minimal");
            assert("Tuning: Minimal profile disables noisy DNS/Timestomping rules", !cfg.SuspiciousDnsQuery.Enabled && !cfg.Timestomping.Enabled && cfg.LsassMemoryAccess.Enabled);
            cfg.ApplyProfilePreset("Strict");
            assert("Tuning: Strict profile enables all rules & lowers thresholds", cfg.SuspiciousDnsQuery.Enabled && !cfg.SuspiciousNetworkConnect.IgnorePrivateIps && !cfg.RegistryPersistence.RequireSuspiciousDetailsForValueScopedKeys);
            cfg.ApplyProfilePreset("Balanced");

            string json = SerializePrettyJson(cfg);
            assert("Tuning: Pretty-printed JSON generated cleanly", json.Contains("\n") && json.Contains("\"LsassMemoryAccess\""));

            string tempJsonPath = Path.Combine(Path.GetTempPath(), "psp_sysmon_selftest_" + Guid.NewGuid().ToString("N") + ".json");
            try
            {
                SaveConfigToPath(cfg, tempJsonPath);
                SysmonTuningConfig reloaded = TryLoadConfigFromPath(tempJsonPath);
                assert("Tuning: JSON save & reload round-trip succeeds", reloaded != null && reloaded.Profile == "Balanced" && reloaded.GetAllRulesByName().Count == 19);

                File.WriteAllText(tempJsonPath, json, Encoding.UTF8);
                SysmonTuningConfig reloadedBom = TryLoadConfigFromPath(tempJsonPath);
                assert("Tuning: UTF-8 BOM JSON (Notepad) reloads cleanly", reloadedBom != null && reloadedBom.LsassMemoryAccess != null && reloadedBom.LsassMemoryAccess.Enabled);
            }
            finally
            {
                try { if (File.Exists(tempJsonPath)) File.Delete(tempJsonPath); } catch { }
            }

            // --- 19. Existing Sysmon Config Audit & Non-Destructive XML Merge ---
            string xmlCfg = SysmonXmlConfigGenerator.GenerateXml(cfg);
            assert("ConfigGen: Sysmon XML config generated cleanly", xmlCfg.Contains("<Sysmon schemaversion=\"4.90\">") && xmlCfg.Contains("<ProcessAccess onmatch=\"include\">"));

            string bareDump =
                "Current configuration:\n" +
                " - Service name:                  Sysmon64\n" +
                " - Network connection:            disabled\n" +
                " - Image loading:                 disabled\n" +
                "No rules installed\n";
            SysmonCoverageReport bareReport = SysmonConfigAuditor.ParseSysmonDumpOutput(bareDump, cfg);
            assert("ConfigAudit: Bare Sysmon install detects missing rules", bareReport.ActiveConfigSource == "BareDefault" && bareReport.MissingCount == 15 && bareReport.CoveredCount == 4);

            string partialThirdPartyDump =
                "Configuration file: C:\\Sysmon\\swiftonsecurity.xml\n" +
                "Rule configuration (version 4.50):\n" +
                " - ProcessCreate       onmatch: exclude   combine rules using 'Or'\n" +
                "        Image                          filter: is           value: 'C:\\Windows\\System32\\svchost.exe'\n" +
                " - ProcessAccess       onmatch: include   combine rules using 'Or'\n" +
                "        TargetImage                    filter: end with     value: '\\lsass.exe'\n" +
                " - DnsQuery            onmatch: include   combine rules using 'Or'\n";
            SysmonCoverageReport partialReport = SysmonConfigAuditor.ParseSysmonDumpOutput(partialThirdPartyDump, cfg);
            SysmonRuleCoverageItem lsassCov = partialReport.RuleResults.Find(r => r.RuleName == SysmonRuleNames.LsassMemoryAccess);
            SysmonRuleCoverageItem dnsCov = partialReport.RuleResults.Find(r => r.RuleName == SysmonRuleNames.SuspiciousDnsQuery);
            SysmonRuleCoverageItem wmiCov = partialReport.RuleResults.Find(r => r.RuleName == SysmonRuleNames.WmiPersistence);
            assert("ConfigAudit: Partial 3rd-party config flags CoveredCustomFilter & MissingInSysmon accurately",
                partialReport.ActiveConfigSource == "CustomThirdParty" &&
                lsassCov != null && lsassCov.Status == SysmonRuleCoverageStatus.CoveredCustomFilter &&
                dnsCov != null && dnsCov.Status == SysmonRuleCoverageStatus.MissingInSysmon &&
                wmiCov != null && wmiCov.Status == SysmonRuleCoverageStatus.MissingInSysmon);

            string legacyExistingXml =
                "<Sysmon schemaversion=\"4.30\">\n" +
                "  <EventFiltering>\n" +
                "    <ProcessCreate onmatch=\"exclude\">\n" +
                "      <Image condition=\"is\">C:\\CustomCorpTool\\agent.exe</Image>\n" +
                "    </ProcessCreate>\n" +
                "  </EventFiltering>\n" +
                "</Sysmon>";
            string mergedOnce = SysmonXmlConfigGenerator.MergeXmlContent(legacyExistingXml, cfg);
            string mergedTwice = SysmonXmlConfigGenerator.MergeXmlContent(mergedOnce, cfg);
            assert("ConfigMerge: Preserves existing user rules, upgrades schema to 4.90, and adds PSP RuleGroups",
                mergedOnce.Contains("C:\\CustomCorpTool\\agent.exe") &&
                mergedOnce.Contains("schemaversion=\"4.90\"") &&
                mergedOnce.Contains("PSP_LsassAccess") &&
                mergedOnce.Contains("PSP_WmiPersistence"));
            assert("ConfigMerge: Re-merging is idempotent (no duplicate PSP RuleGroups)",
                mergedOnce == mergedTwice);

            Helper.WriteToLog(string.Format("Sysmon self-test complete: {0} passed, {1} failed.", passed, failed), failed == 0 ? "OUTPUT" : "ERROR");
            return failed == 0;
        }
    }
}
