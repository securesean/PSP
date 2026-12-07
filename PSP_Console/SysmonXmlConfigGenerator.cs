using System;
using System.Collections.Generic;
using System.IO;
using System.Security;
using System.Text;
using System.Xml.Linq;

namespace PSP_Console
{
    public static class SysmonXmlConfigGenerator
    {
        public static readonly string MergedXmlConfigPath = Path.Combine(Helper.path, "psp_sysmon_merged.xml");

        public static string GenerateAndSave(SysmonTuningConfig config = null, string outputPath = null)
        {
            SysmonTuningConfig cfg = config ?? SysmonRuleEngine.GetConfig();
            string path = string.IsNullOrWhiteSpace(outputPath) ? SysmonRuleEngine.GeneratedXmlConfigPath : outputPath;

            string dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
            {
                Directory.CreateDirectory(dir);
            }

            string xml = GenerateXml(cfg);
            File.WriteAllText(path, xml, new UTF8Encoding(false));
            return path;
        }

        /// <summary>
        /// Non-destructively merges PSP's enabled Sysmon RuleGroups into an existing third-party Sysmon XML config
        /// (such as SwiftOnSecurity or Sysmon Modular) without discarding existing rules.
        /// Re-running on an already-merged file cleanly replaces only prior PSP_* RuleGroups (idempotent).
        /// </summary>
        public static string MergeWithExistingXml(string existingXmlPath, SysmonTuningConfig config = null, string outputPath = null)
        {
            if (string.IsNullOrWhiteSpace(existingXmlPath) || !File.Exists(existingXmlPath))
            {
                throw new FileNotFoundException("Existing Sysmon XML configuration file not found.", existingXmlPath);
            }

            string existingContent = File.ReadAllText(existingXmlPath);
            string mergedXml = MergeXmlContent(existingContent, config);

            string targetPath = string.IsNullOrWhiteSpace(outputPath) ? MergedXmlConfigPath : outputPath;
            string dir = Path.GetDirectoryName(targetPath);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
            {
                Directory.CreateDirectory(dir);
            }

            File.WriteAllText(targetPath, mergedXml, new UTF8Encoding(false));
            return targetPath;
        }

        public static string MergeXmlContent(string existingXmlContent, SysmonTuningConfig config = null)
        {
            SysmonTuningConfig cfg = config ?? SysmonRuleEngine.GetConfig();
            cfg.EnsureDefaultsPopulated();

            XDocument existingDoc = XDocument.Parse(existingXmlContent);
            XElement existingRoot = existingDoc.Root;
            if (existingRoot == null || !existingRoot.Name.LocalName.Equals("Sysmon", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("Provided XML is not a valid <Sysmon> configuration file.");
            }

            // Ensure schemaversion is at least 4.90 so newer Event IDs (25, 26, 27, 28, 29) are supported
            XAttribute schemaAttr = existingRoot.Attribute("schemaversion");
            if (schemaAttr == null)
            {
                existingRoot.SetAttributeValue("schemaversion", "4.90");
            }
            else
            {
                double ver;
                if (double.TryParse(schemaAttr.Value, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out ver) && ver < 4.90)
                {
                    schemaAttr.Value = "4.90";
                }
            }

            XElement eventFiltering = existingRoot.Element("EventFiltering");
            if (eventFiltering == null)
            {
                eventFiltering = new XElement("EventFiltering");
                existingRoot.Add(eventFiltering);
            }

            // If legacy flat event tags exist directly under <EventFiltering>, wrap them in a preserved RuleGroup
            // so Sysmon allows mixing them cleanly with PSP's RuleGroups
            List<XElement> directEventElements = new List<XElement>();
            foreach (XElement child in eventFiltering.Elements())
            {
                if (!child.Name.LocalName.Equals("RuleGroup", StringComparison.OrdinalIgnoreCase))
                {
                    directEventElements.Add(child);
                }
            }
            if (directEventElements.Count > 0)
            {
                XElement preservedGroup = new XElement("RuleGroup",
                    new XAttribute("name", "ExistingUserRules"),
                    new XAttribute("groupRelation", "or"));
                foreach (XElement el in directEventElements)
                {
                    el.Remove();
                    preservedGroup.Add(el);
                }
                eventFiltering.AddFirst(preservedGroup);
            }

            // Remove any prior PSP_* RuleGroups so repeated merges are idempotent
            List<XElement> oldPspGroups = new List<XElement>();
            foreach (XElement rg in eventFiltering.Elements("RuleGroup"))
            {
                XAttribute nameAttr = rg.Attribute("name");
                if (nameAttr != null && nameAttr.Value.StartsWith("PSP_", StringComparison.OrdinalIgnoreCase))
                {
                    oldPspGroups.Add(rg);
                }
            }
            foreach (XElement old in oldPspGroups)
            {
                old.Remove();
            }

            // Parse PSP's generated XML and append ONLY active (enabled) RuleGroups so we never disable user rules
            XDocument pspDoc = XDocument.Parse(GenerateXml(cfg, includeDisabledStubs: false));
            XElement pspFiltering = pspDoc.Root != null ? pspDoc.Root.Element("EventFiltering") : null;
            if (pspFiltering != null)
            {
                foreach (XElement pspGroup in pspFiltering.Elements("RuleGroup"))
                {
                    eventFiltering.Add(new XElement(pspGroup));
                }
            }

            return existingDoc.ToString();
        }

        public static string GenerateXml(SysmonTuningConfig cfg, bool includeDisabledStubs = true)
        {
            if (cfg == null)
            {
                cfg = SysmonTuningConfig.CreateDefault("Balanced");
            }
            cfg.EnsureDefaultsPopulated();

            StringBuilder sb = new StringBuilder();
            sb.AppendLine("<!-- Auto-generated by Personal Security Product (PSP) from sysmon_tuning.json -->");
            sb.AppendLine("<!-- Profile: " + EscapeXml(cfg.Profile) + " | Generated: " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " -->");
            sb.AppendLine("<!-- Apply with: PSP_Console.exe -sysmon-apply  (or Sysmon64.exe -c psp_sysmon_config.xml) -->");
            sb.AppendLine("<Sysmon schemaversion=\"4.90\">");
            sb.AppendLine("  <HashAlgorithms>sha256,imphash</HashAlgorithms>");
            sb.AppendLine("  <CheckRevocation/>");
            sb.AppendLine("  <EventFiltering>");

            // Event ID 1: ProcessCreate
            if (cfg.MasterEnabled && cfg.ProcessCreation.Enabled)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_ProcessCreate\" groupRelation=\"or\">");
                sb.AppendLine("      <ProcessCreate onmatch=\"exclude\">");
                AppendProcessExclusions(sb, "Image", cfg.GlobalExcludedProcesses);
                AppendProcessExclusions(sb, "Image", cfg.ProcessCreation.ExcludedProcesses);
                sb.AppendLine("      </ProcessCreate>");
                sb.AppendLine("    </RuleGroup>");
            }
            else if (includeDisabledStubs)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_ProcessCreate\" groupRelation=\"or\"><ProcessCreate onmatch=\"include\" /></RuleGroup>");
            }

            // Event ID 2: FileCreateTime (Timestomping)
            if (cfg.MasterEnabled && cfg.Timestomping.Enabled)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_Timestomping\" groupRelation=\"or\">");
                sb.AppendLine("      <FileCreateTime onmatch=\"include\">");
                if (cfg.Timestomping.OnlyAlertOnSensitivePaths && cfg.Timestomping.SensitiveTargetPaths.Count > 0)
                {
                    foreach (string path in cfg.Timestomping.SensitiveTargetPaths)
                    {
                        if (!string.IsNullOrWhiteSpace(path))
                        {
                            sb.AppendLine("        <TargetFilename condition=\"contains\">" + EscapeXml(path.Trim()) + "</TargetFilename>");
                        }
                    }
                }
                else
                {
                    foreach (string ext in cfg.Timestomping.TargetExtensions)
                    {
                        if (!string.IsNullOrWhiteSpace(ext))
                        {
                            sb.AppendLine("        <TargetFilename condition=\"end with\">" + EscapeXml(ext.Trim()) + "</TargetFilename>");
                        }
                    }
                }
                sb.AppendLine("      </FileCreateTime>");
                sb.AppendLine("    </RuleGroup>");
            }
            else if (includeDisabledStubs)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_Timestomping\" groupRelation=\"or\"><FileCreateTime onmatch=\"include\" /></RuleGroup>");
            }

            // Event ID 3: NetworkConnect (Monitored LOLBins / rare network processes)
            if (cfg.MasterEnabled && cfg.SuspiciousNetworkConnect.Enabled && cfg.SuspiciousNetworkConnect.MonitoredProcesses.Count > 0)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_NetworkConnect\" groupRelation=\"or\">");
                sb.AppendLine("      <NetworkConnect onmatch=\"include\">");
                foreach (string proc in cfg.SuspiciousNetworkConnect.MonitoredProcesses)
                {
                    if (!string.IsNullOrWhiteSpace(proc))
                    {
                        sb.AppendLine("        <Image condition=\"end with\">" + EscapeXml("\\" + StripWildcards(proc)) + "</Image>");
                    }
                }
                sb.AppendLine("      </NetworkConnect>");
                sb.AppendLine("    </RuleGroup>");
            }
            else if (includeDisabledStubs)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_NetworkConnect\" groupRelation=\"or\"><NetworkConnect onmatch=\"include\" /></RuleGroup>");
            }

            // Event ID 6: DriverLoad (BYOVD & unsigned drivers)
            if (cfg.MasterEnabled && cfg.VulnerableDriverLoad.Enabled)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_DriverLoad\" groupRelation=\"or\">");
                sb.AppendLine("      <DriverLoad onmatch=\"exclude\">");
                sb.AppendLine("        <Signature condition=\"contains\">Microsoft Windows</Signature>");
                sb.AppendLine("      </DriverLoad>");
                sb.AppendLine("      <DriverLoad onmatch=\"include\">");
                foreach (string drv in cfg.VulnerableDriverLoad.VulnerableDriverNames)
                {
                    if (!string.IsNullOrWhiteSpace(drv))
                    {
                        sb.AppendLine("        <ImageLoaded condition=\"end with\">" + EscapeXml("\\" + drv.Trim()) + "</ImageLoaded>");
                    }
                }
                foreach (string path in cfg.VulnerableDriverLoad.SuspiciousDriverPaths)
                {
                    if (!string.IsNullOrWhiteSpace(path))
                    {
                        sb.AppendLine("        <ImageLoaded condition=\"contains\">" + EscapeXml(path.Trim()) + "</ImageLoaded>");
                    }
                }
                sb.AppendLine("      </DriverLoad>");
                sb.AppendLine("    </RuleGroup>");
            }
            else if (includeDisabledStubs)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_DriverLoad\" groupRelation=\"or\"><DriverLoad onmatch=\"include\" /></RuleGroup>");
            }

            // Event ID 7: ImageLoad (DLL Sideloading & Unmanaged .NET)
            if (cfg.MasterEnabled && (cfg.DllSideloading.Enabled || cfg.UnmanagedDotNetLoad.Enabled))
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_ImageLoad\" groupRelation=\"or\">");
                sb.AppendLine("      <ImageLoad onmatch=\"include\">");
                if (cfg.DllSideloading.Enabled)
                {
                    foreach (string dllPath in cfg.DllSideloading.SuspiciousDllPaths)
                    {
                        if (!string.IsNullOrWhiteSpace(dllPath))
                        {
                            sb.AppendLine("        <ImageLoaded condition=\"contains\">" + EscapeXml(dllPath.Trim()) + "</ImageLoaded>");
                        }
                    }
                }
                if (cfg.UnmanagedDotNetLoad.Enabled)
                {
                    foreach (string clrDll in cfg.UnmanagedDotNetLoad.DotNetIndicatorDlls)
                    {
                        if (!string.IsNullOrWhiteSpace(clrDll))
                        {
                            sb.AppendLine("        <ImageLoaded condition=\"end with\">" + EscapeXml("\\" + clrDll.Trim()) + "</ImageLoaded>");
                        }
                    }
                }
                sb.AppendLine("      </ImageLoad>");
                sb.AppendLine("    </RuleGroup>");
            }
            else if (includeDisabledStubs)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_ImageLoad\" groupRelation=\"or\"><ImageLoad onmatch=\"include\" /></RuleGroup>");
            }

            // Event ID 8: CreateRemoteThread
            if (cfg.MasterEnabled && cfg.RemoteThreadInjection.Enabled)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_CreateRemoteThread\" groupRelation=\"or\">");
                sb.AppendLine("      <CreateRemoteThread onmatch=\"exclude\">");
                AppendProcessExclusions(sb, "SourceImage", cfg.GlobalExcludedProcesses);
                AppendProcessExclusions(sb, "SourceImage", cfg.RemoteThreadInjection.ExcludedProcesses);
                sb.AppendLine("      </CreateRemoteThread>");
                sb.AppendLine("    </RuleGroup>");
            }
            else if (includeDisabledStubs)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_CreateRemoteThread\" groupRelation=\"or\"><CreateRemoteThread onmatch=\"include\" /></RuleGroup>");
            }

            // Event ID 9: RawAccessRead
            if (cfg.MasterEnabled && cfg.RawDiskRead.Enabled)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_RawAccessRead\" groupRelation=\"or\">");
                sb.AppendLine("      <RawAccessRead onmatch=\"exclude\">");
                AppendProcessExclusions(sb, "Image", cfg.GlobalExcludedProcesses);
                AppendProcessExclusions(sb, "Image", cfg.RawDiskRead.ExcludedProcesses);
                sb.AppendLine("      </RawAccessRead>");
                sb.AppendLine("    </RuleGroup>");
            }
            else if (includeDisabledStubs)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_RawAccessRead\" groupRelation=\"or\"><RawAccessRead onmatch=\"include\" /></RuleGroup>");
            }

            // Event ID 10: ProcessAccess (LSASS)
            if (cfg.MasterEnabled && cfg.LsassMemoryAccess.Enabled)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_LsassAccess\" groupRelation=\"or\">");
                sb.AppendLine("      <ProcessAccess onmatch=\"include\">");
                foreach (string target in cfg.LsassMemoryAccess.TargetImages)
                {
                    if (!string.IsNullOrWhiteSpace(target))
                    {
                        sb.AppendLine("        <TargetImage condition=\"end with\">" + EscapeXml(target.Trim()) + "</TargetImage>");
                    }
                }
                sb.AppendLine("      </ProcessAccess>");
                sb.AppendLine("      <ProcessAccess onmatch=\"exclude\">");
                AppendProcessExclusions(sb, "SourceImage", cfg.GlobalExcludedProcesses);
                AppendProcessExclusions(sb, "SourceImage", cfg.LsassMemoryAccess.ExcludedProcesses);
                sb.AppendLine("      </ProcessAccess>");
                sb.AppendLine("    </RuleGroup>");
            }
            else if (includeDisabledStubs)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_LsassAccess\" groupRelation=\"or\"><ProcessAccess onmatch=\"include\" /></RuleGroup>");
            }

            // Event IDs 12, 13, 14: RegistryEvent
            if (cfg.MasterEnabled && cfg.RegistryPersistence.Enabled)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_RegistryPersistence\" groupRelation=\"or\">");
                sb.AppendLine("      <RegistryEvent onmatch=\"include\">");
                foreach (string regPat in cfg.RegistryPersistence.WatchedRegistryPatterns)
                {
                    string clean = StripWildcards(regPat);
                    if (!string.IsNullOrWhiteSpace(clean))
                    {
                        sb.AppendLine("        <TargetObject condition=\"contains\">" + EscapeXml(clean) + "</TargetObject>");
                    }
                }
                foreach (string regPat in cfg.RegistryPersistence.ValueScopedRegistryPatterns)
                {
                    string clean = StripWildcards(regPat);
                    if (!string.IsNullOrWhiteSpace(clean))
                    {
                        sb.AppendLine("        <TargetObject condition=\"contains\">" + EscapeXml(clean) + "</TargetObject>");
                    }
                }
                sb.AppendLine("      </RegistryEvent>");
                sb.AppendLine("    </RuleGroup>");
            }
            else if (includeDisabledStubs)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_RegistryPersistence\" groupRelation=\"or\"><RegistryEvent onmatch=\"include\" /></RuleGroup>");
            }

            // Event ID 15: FileCreateStreamHash (ADS)
            if (cfg.MasterEnabled && cfg.AlternateDataStreams.Enabled)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_AlternateDataStreams\" groupRelation=\"or\">");
                sb.AppendLine("      <FileCreateStreamHash onmatch=\"include\">");
                sb.AppendLine("        <TargetFilename condition=\"contains\">:</TargetFilename>");
                sb.AppendLine("      </FileCreateStreamHash>");
                sb.AppendLine("    </RuleGroup>");
            }
            else if (includeDisabledStubs)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_AlternateDataStreams\" groupRelation=\"or\"><FileCreateStreamHash onmatch=\"include\" /></RuleGroup>");
            }

            // Event IDs 17 & 18: PipeEvent
            if (cfg.MasterEnabled && cfg.SuspiciousNamedPipes.Enabled)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_NamedPipes\" groupRelation=\"or\">");
                sb.AppendLine("      <PipeEvent onmatch=\"include\">");
                foreach (string pipe in cfg.SuspiciousNamedPipes.SuspiciousPipePatterns)
                {
                    if (!string.IsNullOrWhiteSpace(pipe))
                    {
                        sb.AppendLine("        <PipeName condition=\"contains\">" + EscapeXml(StripWildcards(pipe)) + "</PipeName>");
                    }
                }
                foreach (string pipe in cfg.SuspiciousNamedPipes.BrowserOnlyPipePatterns)
                {
                    if (!string.IsNullOrWhiteSpace(pipe))
                    {
                        sb.AppendLine("        <PipeName condition=\"contains\">" + EscapeXml(StripWildcards(pipe)) + "</PipeName>");
                    }
                }
                sb.AppendLine("      </PipeEvent>");
                sb.AppendLine("    </RuleGroup>");
            }
            else if (includeDisabledStubs)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_NamedPipes\" groupRelation=\"or\"><PipeEvent onmatch=\"include\" /></RuleGroup>");
            }

            // Event IDs 19, 20, 21: WmiEvent
            if (cfg.MasterEnabled && cfg.WmiPersistence.Enabled)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_WmiPersistence\" groupRelation=\"or\">");
                sb.AppendLine("      <WmiEvent onmatch=\"exclude\" />");
                sb.AppendLine("    </RuleGroup>");
            }
            else if (includeDisabledStubs)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_WmiPersistence\" groupRelation=\"or\"><WmiEvent onmatch=\"include\" /></RuleGroup>");
            }

            // Event ID 22: DnsQuery
            if (cfg.MasterEnabled && cfg.SuspiciousDnsQuery.Enabled)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_DnsQuery\" groupRelation=\"or\">");
                sb.AppendLine("      <DnsQuery onmatch=\"exclude\">");
                foreach (string allowed in cfg.SuspiciousDnsQuery.AllowedDomains)
                {
                    if (!string.IsNullOrWhiteSpace(allowed))
                    {
                        sb.AppendLine("        <QueryName condition=\"end with\">" + EscapeXml(allowed.Trim()) + "</QueryName>");
                    }
                }
                sb.AppendLine("      </DnsQuery>");
                sb.AppendLine("    </RuleGroup>");
            }
            else if (includeDisabledStubs)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_DnsQuery\" groupRelation=\"or\"><DnsQuery onmatch=\"include\" /></RuleGroup>");
            }

            // Event ID 25: ProcessTampering
            if (cfg.MasterEnabled && cfg.ProcessTampering.Enabled)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_ProcessTampering\" groupRelation=\"or\">");
                sb.AppendLine("      <ProcessTampering onmatch=\"exclude\" />");
                sb.AppendLine("    </RuleGroup>");
            }
            else if (includeDisabledStubs)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_ProcessTampering\" groupRelation=\"or\"><ProcessTampering onmatch=\"include\" /></RuleGroup>");
            }

            // Event ID 26: FileDeleteDetected
            if (cfg.MasterEnabled && cfg.SuspiciousFileDeletion.Enabled)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_FileDeleteDetected\" groupRelation=\"or\">");
                sb.AppendLine("      <FileDeleteDetected onmatch=\"include\">");
                foreach (string path in cfg.SuspiciousFileDeletion.WatchedPathPatterns)
                {
                    if (!string.IsNullOrWhiteSpace(path))
                    {
                        sb.AppendLine("        <TargetFilename condition=\"contains\">" + EscapeXml(path.Trim()) + "</TargetFilename>");
                    }
                }
                sb.AppendLine("        <TargetFilename condition=\"end with\">.evtx</TargetFilename>");
                sb.AppendLine("        <TargetFilename condition=\"end with\">.pf</TargetFilename>");
                sb.AppendLine("      </FileDeleteDetected>");
                sb.AppendLine("    </RuleGroup>");
            }
            else if (includeDisabledStubs)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_FileDeleteDetected\" groupRelation=\"or\"><FileDeleteDetected onmatch=\"include\" /></RuleGroup>");
            }

            // Event ID 28: FileBlockShredding
            if (cfg.MasterEnabled && cfg.FileShreddingBlocked.Enabled)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_FileBlockShredding\" groupRelation=\"or\">");
                sb.AppendLine("      <FileBlockShredding onmatch=\"include\">");
                sb.AppendLine("        <TargetFilename condition=\"contains\">\\Users\\</TargetFilename>");
                sb.AppendLine("        <TargetFilename condition=\"contains\">\\Windows\\System32\\winevt\\</TargetFilename>");
                sb.AppendLine("      </FileBlockShredding>");
                sb.AppendLine("    </RuleGroup>");
            }
            else if (includeDisabledStubs)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_FileBlockShredding\" groupRelation=\"or\"><FileBlockShredding onmatch=\"include\" /></RuleGroup>");
            }

            // Event ID 29: FileExecutableDetected (non-blocking PE drop detection in abnormal staging paths)
            if (cfg.MasterEnabled && cfg.ExecutableDropOrBlock.Enabled)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_FileExecutableDetected\" groupRelation=\"or\">");
                sb.AppendLine("      <FileExecutableDetected onmatch=\"include\">");
                foreach (string dropPath in cfg.ExecutableDropOrBlock.SuspiciousDropPaths)
                {
                    if (!string.IsNullOrWhiteSpace(dropPath))
                    {
                        sb.AppendLine("        <TargetFilename condition=\"contains\">" + EscapeXml(dropPath.Trim()) + "</TargetFilename>");
                    }
                }
                sb.AppendLine("      </FileExecutableDetected>");
                sb.AppendLine("    </RuleGroup>");
            }
            else if (includeDisabledStubs)
            {
                sb.AppendLine("    <RuleGroup name=\"PSP_FileExecutableDetected\" groupRelation=\"or\"><FileExecutableDetected onmatch=\"include\" /></RuleGroup>");
            }

            sb.AppendLine("  </EventFiltering>");
            sb.AppendLine("</Sysmon>");
            return sb.ToString();
        }

        private static void AppendProcessExclusions(StringBuilder sb, string tagName, IList<string> processes)
        {
            if (processes == null) return;
            foreach (string raw in processes)
            {
                if (string.IsNullOrWhiteSpace(raw)) continue;
                string clean = StripWildcards(raw.Trim());
                if (string.IsNullOrEmpty(clean)) continue;

                string condition = clean.IndexOf('\\') >= 0 ? "contains" : "end with";
                string val = condition == "end with" ? ("\\" + clean) : clean;
                sb.AppendLine("        <" + tagName + " condition=\"" + condition + "\">" + EscapeXml(val) + "</" + tagName + ">");
            }
        }

        private static string StripWildcards(string value)
        {
            if (string.IsNullOrWhiteSpace(value)) return "";
            string trimmed = value.Trim();
            if (trimmed.IndexOf('*') >= 0 || trimmed.IndexOf('?') >= 0)
            {
                // Pick the longest literal segment so patterns like "\Image File Execution Options\*\Debugger"
                // become valid Sysmon XML contains filters ("\Image File Execution Options\")
                string[] segments = trimmed.Split(new[] { '*', '?' }, StringSplitOptions.RemoveEmptyEntries);
                string best = "";
                foreach (string seg in segments)
                {
                    if (seg.Length > best.Length)
                    {
                        best = seg;
                    }
                }
                return best.Trim();
            }
            return trimmed;
        }

        private static string EscapeXml(string value)
        {
            return SecurityElement.Escape(value ?? "") ?? "";
        }
    }
}
