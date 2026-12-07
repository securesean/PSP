using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.ServiceProcess;
using System.Threading;

/*
 * Sean Pierce
 * Started: Dec 2021
 * Personal Security Product
 * I wrote this while I was home sick so I'm sorry for the typo's, bad structure, and dumb logic
 * */
namespace PSP_Console
{
    class Program
    {
        static EventProcessor eventProcessor;
        static PortScanDetector portScanDetector;
        static MultiChannelEventMonitor multiChannelMonitor;
        static SystemStateMonitor systemStateMonitor;
        static SelfPerformanceMonitor selfPerformanceMonitor;
        private static bool testMode = false;
        private static bool serviceMode = false;
        private static bool noWait = false;
        private static List<int> supportedEventIDList = new List<int>();

        static void Main(string[] args)
        {
            Helper.RegisterGlobalCrashHandlers("PSP_Console");
            try
            {
                RunMain(args);
            }
            catch (Exception ex)
            {
                Helper.LogCrash("PSP_Console.Main Fatal Crash", ex);
                throw;
            }
        }

        private static void RunMain(string[] args)
        {
            bool doInstall = false;
            bool doUninstall = false;
            bool doSecurityEval = false;
            bool doLockdown = false;
            bool doAutoruns = false;

            for (int i = 0; i < args.Length; i++)
            {
                string arg = args[i];
                string lower = arg.ToLower();
                if (lower == "-h" || lower == "--help")
                {
                    printBanner();
                    return;
                }
                if (lower == "-license" || lower == "--license" || lower == "-eula" || lower == "--eula")
                {
                    LicenseManager.DisplayLicense();
                    return;
                }
                if (lower == "-sysmon" || lower == "--sysmon" || lower == "--install-sysmon")
                {
                    SystemStateMonitor.EnsureSysmonInstalled(true, false);
                    return;
                }
                if (lower == "-sysmon-apply" || lower == "--sysmon-apply")
                {
                    string customXml = (i + 1 < args.Length && !args[i + 1].StartsWith("-")) ? args[++i] : null;
                    SystemStateMonitor.EnsureSysmonInstalled(true, true, customXml);
                    return;
                }
                if (lower == "-sysmon-audit" || lower == "--sysmon-audit")
                {
                    PrintSysmonCoverageAudit();
                    return;
                }
                if (lower == "-sysmon-merge" || lower == "--sysmon-merge")
                {
                    string existingXml = (i + 1 < args.Length) ? args[++i] : "";
                    if (string.IsNullOrWhiteSpace(existingXml) || !System.IO.File.Exists(existingXml))
                    {
                        Helper.WriteToLog("Usage: PSP_Console.exe -sysmon-merge <path_to_existing_sysmon_config.xml>", "ERROR");
                        return;
                    }
                    try
                    {
                        string mergedPath = SysmonXmlConfigGenerator.MergeWithExistingXml(existingXml);
                        Helper.WriteToLog("Merged PSP Sysmon rules into existing config without overwriting your rules: " + mergedPath, "OUTPUT");
                        Helper.WriteToLog("Apply the merged config with: PSP_Console.exe -sysmon-apply \"" + mergedPath + "\"", "OUTPUT");
                    }
                    catch (Exception ex)
                    {
                        Helper.WriteToLog("Failed to merge Sysmon XML config: " + ex.Message, "ERROR");
                    }
                    return;
                }
                if (lower == "-sysmon-config" || lower == "--sysmon-config")
                {
                    string xmlPath = SysmonXmlConfigGenerator.GenerateAndSave();
                    Helper.WriteToLog("Generated Sysmon XML config at: " + xmlPath, "OUTPUT");
                    Helper.WriteToLog("Apply with: PSP_Console.exe -sysmon-apply  (or Sysmon64.exe -c \"" + xmlPath + "\")", "OUTPUT");
                    return;
                }
                if (lower == "-sysmon-list" || lower == "--sysmon-list")
                {
                    PrintSysmonRulesTable();
                    return;
                }
                if (lower == "-sysmon-tune" || lower == "--sysmon-tune")
                {
                    SysmonRuleEngine.GetConfig();
                    Helper.WriteToLog("Sysmon tuning config path: " + SysmonRuleEngine.ConfigFilePath, "OUTPUT");
                    PrintSysmonRulesTable();
                    if (Environment.UserInteractive)
                    {
                        try
                        {
                            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("notepad.exe", "\"" + SysmonRuleEngine.ConfigFilePath + "\"") { UseShellExecute = true });
                        }
                        catch
                        {
                        }
                    }
                    return;
                }
                if (lower == "-sysmon-profile" || lower == "--sysmon-profile")
                {
                    string profile = (i + 1 < args.Length) ? args[++i] : "";
                    string msg;
                    bool ok = SysmonRuleEngine.ApplyProfile(profile, out msg);
                    Helper.WriteToLog(msg, ok ? "OUTPUT" : "ERROR");
                    if (ok)
                    {
                        PrintSysmonRulesTable();
                    }
                    return;
                }
                if (lower == "-sysmon-enable" || lower == "--sysmon-enable")
                {
                    string ruleName = (i + 1 < args.Length) ? args[++i] : "";
                    string msg;
                    bool ok = SysmonRuleEngine.SetRuleEnabled(ruleName, true, out msg);
                    Helper.WriteToLog(msg, ok ? "OUTPUT" : "ERROR");
                    return;
                }
                if (lower == "-sysmon-disable" || lower == "--sysmon-disable")
                {
                    string ruleName = (i + 1 < args.Length) ? args[++i] : "";
                    string msg;
                    bool ok = SysmonRuleEngine.SetRuleEnabled(ruleName, false, out msg);
                    Helper.WriteToLog(msg, ok ? "OUTPUT" : "ERROR");
                    return;
                }
                if (lower == "-sysmon-exclude" || lower == "--sysmon-exclude")
                {
                    string ruleName = (i + 1 < args.Length) ? args[++i] : "";
                    string exclusionVal = (i + 1 < args.Length) ? args[++i] : "";
                    string msg;
                    bool ok = SysmonRuleEngine.AddProcessExclusion(ruleName, exclusionVal, out msg);
                    Helper.WriteToLog(msg, ok ? "OUTPUT" : "ERROR");
                    return;
                }
                if (lower == "-sysmon-test" || lower == "--sysmon-test")
                {
                    bool allPassed = SysmonRuleEngine.RunSelfTests();
                    Environment.ExitCode = allPassed ? 0 : 1;
                    return;
                }
                if (lower == "-securityevaluation" || lower == "--securityevaluation" || lower == "--security-evaluation")
                {
                    doSecurityEval = true;
                }
                if (lower == "-lockdown" || lower == "--lockdown")
                {
                    doLockdown = true;
                }
                if (lower == "-autoruns" || lower == "--autoruns")
                {
                    doAutoruns = true;
                }
                if (lower == "-t" || lower == "--test")
                {
                    testMode = true;
                }
                if (lower == "-install" || lower == "--install")
                {
                    doInstall = true;
                }
                if (lower == "-uninstall" || lower == "--uninstall")
                {
                    doUninstall = true;
                }
                if (lower == "-service" || lower == "--service")
                {
                    serviceMode = true;
                }
                if (lower == "-nowait" || lower == "--no-wait")
                {
                    noWait = true;
                }
            }

            if (doSecurityEval)
            {
                SecurityEvaluator.RunSecurityEvaluation(doAutoruns);
                if (!noWait)
                {
                    Helper.WriteToLog("Press Any key to exit");
                    if (!Console.IsInputRedirected)
                    {
                        Console.ReadKey();
                    }
                    else
                    {
                        Console.ReadLine();
                    }
                }
                return;
            }

            if (doAutoruns)
            {
                ToastActionHandler.LaunchOrDownloadAutoruns();
                return;
            }

            if (doLockdown)
            {
                using (ManualResetEvent waitEvent = new ManualResetEvent(noWait))
                {
                    SecurityEvaluator.RunLockdownMode(waitEvent, !noWait);
                }
                return;
            }

            if (doInstall)
            {
                ServiceManager.InstallService();
                return;
            }

            if (doUninstall)
            {
                ServiceManager.UninstallService();
                return;
            }

            if (serviceMode || (!Environment.UserInteractive && args.Length == 0))
            {
                ServiceBase.Run(new PSPService());
                return;
            }

            ToastHelper.EnsureAlertDirectories();
            LicenseManager.EnsureFirstRunLicenseShown();
            ServiceManager.EnsureUserModeNotifierRunning();
            if (!testMode)
            {
                AuditPolicyManager.EnsureRecommendedAuditPolicies();
            }

            eventProcessor = new EventProcessor();
            eventProcessor.TestMode = testMode;

            Helper.WriteToLog("Initiallizing EventProcessor. Starting Security Event Subscription");
            subscribe();

            if (!noWait && !Console.IsInputRedirected)
            {
                Helper.WriteToLog("Press Any key to exit");
                Console.ReadKey();
            }
        }

        private static void PrintSysmonCoverageAudit()
        {
            SysmonCoverageReport report = SysmonConfigAuditor.AuditLiveSystem();
            Helper.WriteToLog("==================== SYSMON CONFIGURATION COVERAGE AUDIT ====================", "OUTPUT");
            Helper.WriteToLog("Sysmon Installed : " + report.IsSysmonInstalled + " | Running: " + report.IsSysmonRunning +
                              (string.IsNullOrEmpty(report.ServiceName) ? "" : (" (" + report.ServiceName + ")")), "OUTPUT");
            Helper.WriteToLog("Config Source    : " + report.ActiveConfigSource + " | Inspection: " + report.InspectionMethod, "OUTPUT");
            if (!string.IsNullOrEmpty(report.ActiveConfigFile))
            {
                Helper.WriteToLog("Active Config    : " + report.ActiveConfigFile, "OUTPUT");
            }
            Helper.WriteToLog("Coverage Summary : " + report.CoveredCount + " covered, " + report.MissingCount + " MISSING out of " + report.EnabledPspRulesCount + " enabled PSP rules", report.MissingCount > 0 ? "ERROR" : "OUTPUT");
            Helper.WriteToLog("------------------------------------------------------------------------------------------", "OUTPUT");
            Helper.WriteToLog(string.Format("{0,-26} {1,-11} {2,-20} {3}", "Rule Name", "Event IDs", "Status", "Detail"), "OUTPUT");
            Helper.WriteToLog("------------------------------------------------------------------------------------------", "OUTPUT");
            foreach (SysmonRuleCoverageItem item in report.RuleResults)
            {
                string statusText = item.Status == SysmonRuleCoverageStatus.Covered ? "COVERED"
                                  : item.Status == SysmonRuleCoverageStatus.CoveredCustomFilter ? "CUSTOM FILTER"
                                  : item.Status == SysmonRuleCoverageStatus.MissingInSysmon ? "MISSING IN SYSMON"
                                  : item.Status == SysmonRuleCoverageStatus.DisabledInPsp ? "DISABLED IN PSP"
                                  : "UNKNOWN";
                string level = item.Status == SysmonRuleCoverageStatus.MissingInSysmon ? "ERROR" : "OUTPUT";
                Helper.WriteToLog(string.Format("{0,-26} {1,-11} {2,-20} {3}", item.RuleName, item.EventIds, statusText, item.Detail), level);
            }
            Helper.WriteToLog("------------------------------------------------------------------------------------------", "OUTPUT");
            if (!report.IsSysmonInstalled)
            {
                Helper.WriteToLog("Next step: Run 'PSP_Console.exe -sysmon' to install Sysmon with PSP's tuned low-FP config.", "OUTPUT");
            }
            else if (report.MissingCount > 0)
            {
                Helper.WriteToLog("Next steps:", "OUTPUT");
                Helper.WriteToLog("  - Replace with PSP's low-FP config : PSP_Console.exe -sysmon-apply", "OUTPUT");
                Helper.WriteToLog("  - Keep your existing XML & merge   : PSP_Console.exe -sysmon-merge <your_config.xml>", "OUTPUT");
            }
        }

        private static void PrintSysmonRulesTable()
        {
            SysmonTuningConfig cfg = SysmonRuleEngine.GetConfig();
            Helper.WriteToLog("Sysmon Tuning Config : " + SysmonRuleEngine.ConfigFilePath, "OUTPUT");
            Helper.WriteToLog("Active Profile       : " + cfg.Profile + " | MasterEnabled: " + cfg.MasterEnabled + " | AutoReload: " + cfg.AutoReloadConfig, "OUTPUT");
            Helper.WriteToLog("------------------------------------------------------------------------------------------", "OUTPUT");
            Helper.WriteToLog(string.Format("{0,-26} {1,-11} {2,-9} {3,-9} {4,-9} {5}", "Rule Name", "Event IDs", "Enabled", "Severity", "Cooldown", "Exclusions"), "OUTPUT");
            Helper.WriteToLog("------------------------------------------------------------------------------------------", "OUTPUT");
            foreach (SysmonRuleSummary summary in SysmonRuleEngine.GetRuleSummaries(cfg))
            {
                Helper.WriteToLog(string.Format("{0,-26} {1,-11} {2,-9} {3,-9} {4,-9} {5}",
                    summary.RuleName,
                    summary.EventIds,
                    summary.Enabled ? "ON" : "OFF",
                    summary.Severity,
                    summary.CooldownSeconds + "s",
                    summary.ExclusionCount), "OUTPUT");
            }
            Helper.WriteToLog("------------------------------------------------------------------------------------------", "OUTPUT");
        }

        private static void printBanner()
        {
            string help = "Supported parameters:\n" +
                          "  -install / --install        Copy PSP to Program Files, install as a Windows Service, and register the toast notifier\n" +
                          "  -uninstall / --uninstall    Remove the PSP Windows Service, toast notifier, and Program Files installation\n" +
                          "  -SecurityEvaluation         Audit WinRM/RDP/SMB/SSH, Guest & Admin accounts, LocalAccountTokenFilterPolicy,\n" +
                          "                              recursive Admin/Remote groups, weird services, listening ports, and AuditPol\n" +
                          "  -Lockdown                   Stop WinRM/LanMan/RDP/SSH and listen on their ports to block & alert on connections\n" +
                          "  -sysmon                     Download and install Sysinternals Sysmon with PSP's tuned XML configuration\n" +
                          "  -sysmon-audit               Audit active Sysmon configuration to verify which PSP detections will actually fire\n" +
                          "  -sysmon-apply [xmlPath]     Generate and apply PSP's tuned Sysmon XML config (or a custom/merged XML) to Sysmon\n" +
                          "  -sysmon-merge <xmlPath>     Non-destructively merge PSP rules into an existing third-party Sysmon XML config\n" +
                          "  -sysmon-config              Generate psp_sysmon_config.xml from sysmon_tuning.json without modifying Sysmon\n" +
                          "  -sysmon-tune                Open sysmon_tuning.json for editing (changes hot-reload automatically)\n" +
                          "  -sysmon-list                List all Sysmon detection rules, Event IDs, status, severity, and exclusions\n" +
                          "  -sysmon-profile <name>      Apply preset tuning profile: Balanced, Strict, or Minimal\n" +
                          "  -sysmon-enable <rule|all>   Enable a Sysmon detection rule (or all rules)\n" +
                          "  -sysmon-disable <rule|all>  Disable a Sysmon detection rule (or all rules)\n" +
                          "  -sysmon-exclude <rule|global> <proc>  Add a process/pattern exclusion to a rule or globally\n" +
                          "  -sysmon-test                Run offline self-tests across all Sysmon detection rules and tuning controls\n" +
                          "  -autoruns                   Download and launch Sysinternals Autoruns\n" +
                          "  -t / --test                 Trigger self-test security events to verify end-to-end functionality\n" +
                          "  -license / --eula           Display Basic License and End-User License Agreement (EULA)\n" +
                          "  -h / --help                 Show this help message";
            Console.WriteLine(help);
            Helper.WriteToLog(help);
        }

        public static void RunServiceSubscription(ManualResetEvent stopEvent)
        {
            AuditPolicyManager.EnsureRecommendedAuditPolicies();
            eventProcessor = new EventProcessor();
            eventProcessor.TestMode = false;
            Helper.WriteToLog("Initializing EventProcessor in Windows Service mode. Starting Security Event Subscription");
            subscribe(stopEvent);
        }

        public static void subscribe(ManualResetEvent stopEvent = null)
        {
            EventLogWatcher SecurityWatcher = null;
            EventLogWatcher SecurityAuditingWatcher = null;
            try
            {
                // If the query is too board and is slowing the system down too much then I could probably improve performance 
                // by scoping down the query: https://docs.microsoft.com/en-us/previous-versions/bb671202(v=vs.90)?redirectedfrom=MSDN
                EventLogQuery securityQuery = new EventLogQuery("Security", PathType.LogName,
                "*[System[" +
                // Logon success/failed
                "EventID=4624 or EventID=4625 or " +
                // User Logged on with creds
                "EventID=4648 or " +

                // Cleared Log
                "EventID=1102 or " +

                // User Group Enumerated - will probably remove this
                "EventID=4798 or EventID=4799 or " +

                // User Created
                // This is a great resource: https://ebookreading.net/view/book/EB9781119390640_12.html
                "EventID=4720 or " +
                "EventID=4722 or " + // 'user account was enabled"
                "EventID=4732 or " + // 'user was added to a local group - look for Admin Group SID"

                // User Deleted
                "EventID=4726 or " +

                // User Password Reset
                "EventID=4724 or " +

                // Security System Extention
                "EventID=4697 or " +    // Server Installed
                "EventID=4610 or EventID=4611 or EventID=4614 or EventID=4622" +    // Lsass Stuff

                "]]");

                supportedEventIDList.Clear();
                supportedEventIDList.Add(4624);
                supportedEventIDList.Add(4625);
                supportedEventIDList.Add(4648);
                supportedEventIDList.Add(1102);
                supportedEventIDList.Add(4798);
                supportedEventIDList.Add(4799);
                supportedEventIDList.Add(4720);
                supportedEventIDList.Add(4722);
                supportedEventIDList.Add(4732);
                supportedEventIDList.Add(4726);
                supportedEventIDList.Add(4724);
                supportedEventIDList.Add(4697);
                supportedEventIDList.Add(4610);
                supportedEventIDList.Add(4611);
                supportedEventIDList.Add(4614);
                supportedEventIDList.Add(4622);

                SecurityWatcher = new EventLogWatcher(securityQuery);
                SecurityWatcher.EventRecordWritten += new EventHandler<EventRecordWrittenEventArgs>(EventLogEventRead);
                SecurityWatcher.Enabled = true;

                portScanDetector = new PortScanDetector(new[] { 80, 443, 22 });
                portScanDetector.Start();

                multiChannelMonitor = new MultiChannelEventMonitor();
                multiChannelMonitor.Start();

                systemStateMonitor = new SystemStateMonitor();
                systemStateMonitor.Start();

                selfPerformanceMonitor = new SelfPerformanceMonitor(eventProcessor);
                selfPerformanceMonitor.Start();

                Helper.WriteToLog("Subscribed");
                while (stopEvent == null || !stopEvent.WaitOne(1000))
                {
                    RuleEngine.ProcessPendingActionFiles();

                    if (testMode)
                    {
                        portScanDetector.TriggerSelfTestConnection();

                        // Natively Supported Events
                        eventProcessor.trigger_process4624_LogonSuccess();
                        eventProcessor.trigger_process4625_LogonFailed();
                        eventProcessor.trigger_process1102_SecuritytLogCleared();
                        eventProcessor.trigger_process4798_LocalGroupEnum();
                        eventProcessor.trigger_process4799_SecurityGroupEnum();
                        eventProcessor.trigger_process4726_UserDeleted();
                        eventProcessor.trigger_process4720_UserCreated();
                        eventProcessor.trigger_process4722_UserEnabled();
                        eventProcessor.trigger_process4732_UserAddedToGroup();
                        eventProcessor.trigger_process4648_UserLogonWithCreds();
                        eventProcessor.trigger_process4724_PasswordReset();

                        // Events supported by "Security System Extension"
                        eventProcessor.trigger_process4697_ServiceInstalled();
                        eventProcessor.trigger_process4622_LsassLoadedPackage();
                        eventProcessor.trigger_process4614_NotifcationPackageLoaded();
                        eventProcessor.trigger_process4611_LsassLogon();
                        eventProcessor.trigger_process4610_LsassLoadedAuthPackage();

                        // Wait for events to roll in
                        System.Threading.Thread.Sleep(5000);

                        List<int> missingEventIDs = new List<int>();
                        foreach (int eventID in supportedEventIDList)
                        {
                            if (!eventProcessor.TestTriggeredEventIDs.Contains(eventID))
                            {
                                missingEventIDs.Add(eventID);
                            }
                        }

                        if (missingEventIDs.Count > 0)
                        {
                            Helper.WriteToLog("Detected missing events during self-test. Attempting to automatically enable required Windows Audit Policies...", "OUTPUT");
                            HashSet<string> enabledPolicies = AuditPolicyManager.EnableAuditPoliciesForEvents(missingEventIDs);
                            if (enabledPolicies.Count > 0)
                            {
                                Helper.WriteToLog("Re-testing previously unsupported events after enabling Audit Policies...", "TEST");
                                if (missingEventIDs.Contains(4624)) eventProcessor.trigger_process4624_LogonSuccess();
                                if (missingEventIDs.Contains(4625)) eventProcessor.trigger_process4625_LogonFailed();
                                if (missingEventIDs.Contains(4648)) eventProcessor.trigger_process4648_UserLogonWithCreds();
                                if (missingEventIDs.Contains(4697)) eventProcessor.trigger_process4697_ServiceInstalled();
                                if (missingEventIDs.Contains(4720)) eventProcessor.trigger_process4720_UserCreated();
                                if (missingEventIDs.Contains(4722)) eventProcessor.trigger_process4722_UserEnabled();
                                if (missingEventIDs.Contains(4724)) eventProcessor.trigger_process4724_PasswordReset();
                                if (missingEventIDs.Contains(4726)) eventProcessor.trigger_process4726_UserDeleted();
                                if (missingEventIDs.Contains(4732)) eventProcessor.trigger_process4732_UserAddedToGroup();
                                if (missingEventIDs.Contains(4798)) eventProcessor.trigger_process4798_LocalGroupEnum();
                                if (missingEventIDs.Contains(4799)) eventProcessor.trigger_process4799_SecurityGroupEnum();
                                System.Threading.Thread.Sleep(5000);
                            }
                        }

                        foreach (int eventID in supportedEventIDList)
                        {
                            if (eventProcessor.TestTriggeredEventIDs.Contains(eventID))
                            {
                                Helper.WriteToLog("Event Supported " + eventID.ToString(), "OUTPUT");
                            }
                            else
                            {
                                Helper.WriteToLog("Event NOT Supported " + eventID.ToString(), "ERROR");
                            }
                        }

                        if (!noWait && !Console.IsInputRedirected)
                        {
                            Helper.WriteToLog("Press Any key to exit");
                            Console.ReadKey();
                        }
                        return;
                    }

                    if (stopEvent == null)
                    {
                        System.Threading.Thread.Sleep(10000);
                    }
                    else
                    {
                        ServiceManager.EnsureUserModeNotifierRunning();
                    }
                }
            }
            catch (EventLogReadingException e)
            {
                Helper.WriteToLog("Error reading the log: {0}" + e.Message, "ERROR");
            }
            catch (System.UnauthorizedAccessException e)
            {
                Helper.WriteToLog("Error reading the log (Access Denied - Try running as High intrgrity): " + e.Message, "ERROR");
            }
            finally
            {
                if (SecurityWatcher != null)
                {
                    SecurityWatcher.Enabled = false;
                    SecurityWatcher.Dispose();
                }
                if (SecurityAuditingWatcher != null)
                {
                    SecurityAuditingWatcher.Dispose();
                }
                if (selfPerformanceMonitor != null)
                {
                    selfPerformanceMonitor.Stop();
                }
                if (systemStateMonitor != null)
                {
                    systemStateMonitor.Stop();
                }
                if (multiChannelMonitor != null)
                {
                    multiChannelMonitor.Stop();
                }
                if (portScanDetector != null)
                {
                    portScanDetector.Stop();
                }
                if (eventProcessor != null)
                {
                    eventProcessor.Stop();
                }
            }
        }

        // Callback method that gets executed when an event is reported to the subscription.
        public static void EventLogEventRead(object obj, EventRecordWrittenEventArgs eventRecord)
        {
            if (eventRecord.EventRecord == null)
            {
                Helper.WriteToLog("The event instance was null.", "ERROR");
                return;
            }

            switch (eventRecord.EventRecord.Id)
            {
                // Natively Supported Events
                case 4624:
                    eventProcessor.process4624_LogonSuccess(eventRecord);
                    break;
                case 4625:
                    eventProcessor.process4625_LogonFailed(eventRecord);
                    break;
                case 1102:
                    eventProcessor.process1102_SecuritytLogCleared(eventRecord);
                    break;

                // User Related
                case 4798:
                    eventProcessor.process4798_LocalGroupEnum(eventRecord);
                    break;
                case 4799:
                    eventProcessor.process4799_SecurityGroupEnum(eventRecord);
                    break;
                case 4726:
                    eventProcessor.process4726_UserDeleted(eventRecord);
                    break;
                case 4720:
                    eventProcessor.process4720_UserCreated(eventRecord);
                    break;
                case 4722:
                    eventProcessor.process4722_UserEnabled(eventRecord);
                    break;
                case 4732:
                    eventProcessor.process4732_UserAddedToGroup(eventRecord);
                    break;
                case 4648:
                    eventProcessor.process4648_UserLogonWithCreds(eventRecord);
                    break;
                case 4724:
                    eventProcessor.process4724_PasswordReset(eventRecord);
                    break;

                // Events supported by "Security System Extension"
                case 4697:
                    eventProcessor.process4697_ServiceInstalled(eventRecord);
                    break;
                case 4622:
                    eventProcessor.process4622_LsassLoadedPackage(eventRecord);
                    break;
                case 4614:
                    eventProcessor.process4614_NotifcationPackageLoaded(eventRecord);
                    break;
                case 4611:
                    eventProcessor.process4611_LsassLogon(eventRecord);
                    break;
                case 4610:
                    eventProcessor.process4610_LsassLoadedAuthPackage(eventRecord);
                    break;

                default:
                    Helper.WriteToLog("Unsupported Log ID: " + eventRecord.EventRecord.Id, "ERROR");
                    break;
            }
        }
    }
}
