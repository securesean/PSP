using Microsoft.Win32;
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.ServiceProcess;
using System.Threading;
using System.Windows.Forms;

namespace PSP_Notifier
{
    internal sealed class TrayApplicationContext : ApplicationContext
    {
        private const int AlertPollIntervalMs = 1000;
        private const int HealthPollIntervalMs = 3000;
        private const int UiSyncIntervalMs = 1000;
        private const int MaxNotifyIconTextLength = 63;

        private readonly int _sessionId;
        private readonly Icon _greenIcon;
        private readonly Icon _yellowIcon;
        private readonly Icon _redIcon;
        private readonly NotifyIcon _notifyIcon;
        private readonly ContextMenuStrip _contextMenu;
        private readonly Font _boldMenuFont;

        private readonly ToolStripMenuItem _statusMenuItem;
        private readonly ToolStripMenuItem _detailsMenuItem;
        private readonly ToolStripMenuItem _startServiceItem;
        private readonly ToolStripMenuItem _restartServiceItem;
        private readonly ToolStripMenuItem _stopServiceItem;
        private readonly ToolStripMenuItem _installServiceItem;
        private readonly ToolStripSeparator _serviceActionsSeparator;

        private readonly FileSystemWatcher _alertsWatcher;
        private readonly System.Threading.Timer _alertPollTimer;
        private readonly System.Threading.Timer _healthPollTimer;
        private readonly System.Windows.Forms.Timer _uiSyncTimer;

        private volatile PspHealthSnapshot _latestSnapshot;
        private PspHealthSnapshot _appliedSnapshot;
        private int _appliedAlertCount = -1;
        private int _healthCheckInProgress = 0;
        private bool _disposed = false;

        public TrayApplicationContext()
        {
            _sessionId = Process.GetCurrentProcess().SessionId;

            _greenIcon = TrayIconGenerator.CreateStatusIcon(PspHealthLevel.Healthy);
            _yellowIcon = TrayIconGenerator.CreateStatusIcon(PspHealthLevel.Warning);
            _redIcon = TrayIconGenerator.CreateStatusIcon(PspHealthLevel.Error);

            _contextMenu = new ContextMenuStrip();
            _contextMenu.Opening += OnContextMenuOpening;
            _boldMenuFont = new Font(_contextMenu.Font, FontStyle.Bold);

            _statusMenuItem = new ToolStripMenuItem("PSP: Checking status...")
            {
                Enabled = false,
                Font = _boldMenuFont
            };

            _detailsMenuItem = new ToolStripMenuItem("Session " + _sessionId + "  |  Alerts shown: 0")
            {
                Enabled = false
            };

            _startServiceItem = new ToolStripMenuItem("Start PSP Service", null, (s, e) => RunElevatedServiceCommand("net.exe", "start " + ServiceHealthMonitor.ServiceName, "Start PSP Service"));
            _restartServiceItem = new ToolStripMenuItem("Restart PSP Service", null, (s, e) => RunElevatedServiceCommand("cmd.exe", "/c \"net stop " + ServiceHealthMonitor.ServiceName + " && net start " + ServiceHealthMonitor.ServiceName + "\"", "Restart PSP Service"));
            _stopServiceItem = new ToolStripMenuItem("Stop PSP Service", null, (s, e) => RunElevatedServiceCommand("net.exe", "stop " + ServiceHealthMonitor.ServiceName, "Stop PSP Service"));
            _installServiceItem = new ToolStripMenuItem("Install && Start Service...", null, (s, e) => InstallServiceElevated());
            _serviceActionsSeparator = new ToolStripSeparator();

            ToolStripMenuItem openLogsItem = new ToolStripMenuItem("Open Logs Folder", null, (s, e) => OpenLogsFolder());
            ToolStripMenuItem openTodayLogItem = new ToolStripMenuItem("Open Today's Log", null, (s, e) => OpenTodayLog());
            ToolStripMenuItem tuneSysmonItem = new ToolStripMenuItem("Tune Sysmon Rules...", null, (s, e) => OpenSysmonTuningConfig());
            ToolStripMenuItem refreshItem = new ToolStripMenuItem("Refresh Status", null, (s, e) => TriggerImmediateHealthRefresh());
            ToolStripMenuItem exitItem = new ToolStripMenuItem("Exit Notifier", null, (s, e) => ExitThread());

            _contextMenu.Items.Add(_statusMenuItem);
            _contextMenu.Items.Add(_detailsMenuItem);
            _contextMenu.Items.Add(new ToolStripSeparator());
            _contextMenu.Items.Add(_startServiceItem);
            _contextMenu.Items.Add(_restartServiceItem);
            _contextMenu.Items.Add(_stopServiceItem);
            _contextMenu.Items.Add(_installServiceItem);
            _contextMenu.Items.Add(_serviceActionsSeparator);
            _contextMenu.Items.Add(openLogsItem);
            _contextMenu.Items.Add(openTodayLogItem);
            _contextMenu.Items.Add(tuneSysmonItem);
            _contextMenu.Items.Add(refreshItem);
            _contextMenu.Items.Add(new ToolStripSeparator());
            _contextMenu.Items.Add(exitItem);

            _notifyIcon = new NotifyIcon
            {
                ContextMenuStrip = _contextMenu,
                Visible = false
            };
            _notifyIcon.DoubleClick += (s, e) => OpenLogsFolder();

            // Perform initial synchronous health check so the tray icon displays accurate status immediately
            _latestSnapshot = ServiceHealthMonitor.CheckHealth(Program.AlertPipelineHealthy);
            SyncUiFromLatestState();
            _notifyIcon.Visible = true;

            Program.WriteNotifierLog("System tray icon initialized. Initial status: " + _latestSnapshot.StatusLabel);

            SystemEvents.SessionEnding += OnSessionEnding;

            // Initialize FileSystemWatcher for instant alert delivery
            try
            {
                _alertsWatcher = new FileSystemWatcher(Program.AlertsPath, "*.json");
                _alertsWatcher.NotifyFilter = NotifyFilters.FileName | NotifyFilters.CreationTime | NotifyFilters.LastWrite;
                _alertsWatcher.Created += (s, e) => Program.ProcessPendingAlerts();
                _alertsWatcher.EnableRaisingEvents = true;
            }
            catch (Exception ex)
            {
                Program.WriteNotifierLog("Failed to initialize FileSystemWatcher: " + ex.Message);
            }

            // Background timers keep disk I/O and SCM queries off the WinForms UI thread
            _alertPollTimer = new System.Threading.Timer(_ => Program.ProcessPendingAlerts(), null, 0, AlertPollIntervalMs);
            _healthPollTimer = new System.Threading.Timer(_ => RefreshHealthBackground(), null, HealthPollIntervalMs, HealthPollIntervalMs);

            _uiSyncTimer = new System.Windows.Forms.Timer
            {
                Interval = UiSyncIntervalMs
            };
            _uiSyncTimer.Tick += (s, e) => SyncUiFromLatestState();
            _uiSyncTimer.Start();
        }

        private void OnContextMenuOpening(object sender, CancelEventArgs e)
        {
            SyncUiFromLatestState();
        }

        private void OnSessionEnding(object sender, SessionEndingEventArgs e)
        {
            Program.WriteNotifierLog("User session ending (" + e.Reason + "); shutting down tray icon.");
            Application.Exit();
        }

        private void RefreshHealthBackground()
        {
            if (_disposed)
            {
                return;
            }

            if (Interlocked.Exchange(ref _healthCheckInProgress, 1) == 1)
            {
                return;
            }

            try
            {
                _latestSnapshot = ServiceHealthMonitor.CheckHealth(Program.AlertPipelineHealthy);
            }
            catch (Exception ex)
            {
                Program.WriteNotifierLog("Health check error: " + ex.Message);
            }
            finally
            {
                Interlocked.Exchange(ref _healthCheckInProgress, 0);
            }
        }

        private void TriggerImmediateHealthRefresh()
        {
            ThreadPool.QueueUserWorkItem(_ =>
            {
                RefreshHealthBackground();
            });
        }

        private void SyncUiFromLatestState()
        {
            if (_disposed)
            {
                return;
            }

            PspHealthSnapshot snapshot = _latestSnapshot;
            if (snapshot != null && snapshot.HasMeaningfulChangeFrom(_appliedSnapshot))
            {
                if (_appliedSnapshot != null)
                {
                    Program.WriteNotifierLog("PSP health status changed: " + _appliedSnapshot.StatusLabel + " -> " + snapshot.StatusLabel);
                }

                Icon targetIcon;
                switch (snapshot.Level)
                {
                    case PspHealthLevel.Healthy:
                        targetIcon = _greenIcon;
                        break;
                    case PspHealthLevel.Warning:
                        targetIcon = _yellowIcon;
                        break;
                    default:
                        targetIcon = _redIcon;
                        break;
                }

                if (!ReferenceEquals(_notifyIcon.Icon, targetIcon))
                {
                    _notifyIcon.Icon = targetIcon;
                }

                _notifyIcon.Text = TruncateTooltip(snapshot.TooltipText);
                _statusMenuItem.Text = "PSP: " + snapshot.StatusLabel;

                UpdateServiceActionItems(snapshot);
                _appliedSnapshot = snapshot;
            }

            int alertCount = Program.AlertsDisplayedCount;
            if (alertCount != _appliedAlertCount)
            {
                _appliedAlertCount = alertCount;
                _detailsMenuItem.Text = "Session " + _sessionId + "  |  Alerts shown: " + alertCount;
            }
        }

        private void UpdateServiceActionItems(PspHealthSnapshot snapshot)
        {
            if (snapshot.IsServiceInstalled)
            {
                bool isRunning = snapshot.ServiceStatus == ServiceControllerStatus.Running;
                bool isTransitioning = snapshot.ServiceStatus == ServiceControllerStatus.StartPending
                    || snapshot.ServiceStatus == ServiceControllerStatus.StopPending
                    || snapshot.ServiceStatus == ServiceControllerStatus.ContinuePending
                    || snapshot.ServiceStatus == ServiceControllerStatus.PausePending;

                _installServiceItem.Visible = false;
                _startServiceItem.Visible = !isRunning;
                _startServiceItem.Enabled = !isTransitioning;
                _restartServiceItem.Visible = isRunning;
                _restartServiceItem.Enabled = !isTransitioning;
                _stopServiceItem.Visible = isRunning;
                _stopServiceItem.Enabled = !isTransitioning;
                _serviceActionsSeparator.Visible = true;
            }
            else
            {
                bool canInstall = File.Exists(GetConsoleExePath());
                _startServiceItem.Visible = false;
                _restartServiceItem.Visible = false;
                _stopServiceItem.Visible = false;
                _installServiceItem.Visible = canInstall;
                _serviceActionsSeparator.Visible = canInstall;
            }
        }

        private void RunElevatedServiceCommand(string fileName, string arguments, string actionDescription)
        {
            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    Program.WriteNotifierLog("User requested tray action: " + actionDescription);
                    ProcessStartInfo psi = new ProcessStartInfo(fileName, arguments)
                    {
                        UseShellExecute = true,
                        Verb = "runas",
                        WindowStyle = ProcessWindowStyle.Hidden
                    };

                    using (Process proc = Process.Start(psi))
                    {
                        if (proc != null)
                        {
                            proc.WaitForExit(15000);
                        }
                    }
                }
                catch (Win32Exception ex)
                {
                    // ERROR_CANCELLED (1223) when user declines UAC prompt
                    if (ex.NativeErrorCode != 1223)
                    {
                        Program.WriteNotifierLog("Failed to execute '" + actionDescription + "': " + ex.Message);
                    }
                }
                catch (Exception ex)
                {
                    Program.WriteNotifierLog("Failed to execute '" + actionDescription + "': " + ex.Message);
                }
                finally
                {
                    RefreshHealthBackground();
                }
            });
        }

        private void InstallServiceElevated()
        {
            string consoleExe = GetConsoleExePath();
            if (!File.Exists(consoleExe))
            {
                Program.WriteNotifierLog("Cannot install service: PSP_Console.exe not found at " + consoleExe);
                return;
            }

            RunElevatedServiceCommand(consoleExe, "-install", "Install & Start PSP Service");
        }

        private void OpenLogsFolder()
        {
            try
            {
                if (!Directory.Exists(Program.BasePath))
                {
                    Directory.CreateDirectory(Program.BasePath);
                }

                Process.Start(new ProcessStartInfo("explorer.exe", "\"" + Program.BasePath + "\"")
                {
                    UseShellExecute = true
                });
            }
            catch (Exception ex)
            {
                Program.WriteNotifierLog("Failed to open logs folder: " + ex.Message);
            }
        }

        private void OpenTodayLog()
        {
            try
            {
                string dateSuffix = DateTime.Now.Date.ToShortDateString().Replace('/', '_') + ".txt";
                string serviceLog = Path.Combine(Program.BasePath, "PSP_Log_" + dateSuffix);
                string notifierLog = Path.Combine(Program.BasePath, "PSP_Notifier_Log_" + dateSuffix);

                string target = File.Exists(serviceLog) ? serviceLog : (File.Exists(notifierLog) ? notifierLog : null);
                if (target != null)
                {
                    Process.Start(new ProcessStartInfo(target)
                    {
                        UseShellExecute = true,
                        Verb = "open"
                    });
                }
                else
                {
                    OpenLogsFolder();
                }
            }
            catch (Exception ex)
            {
                Program.WriteNotifierLog("Failed to open today's log: " + ex.Message);
            }
        }

        private void OpenSysmonTuningConfig()
        {
            try
            {
                string configPath = Path.Combine(Program.BasePath, "sysmon_tuning.json");
                if (!File.Exists(configPath))
                {
                    string consoleExe = GetConsoleExePath();
                    if (File.Exists(consoleExe))
                    {
                        Process.Start(new ProcessStartInfo(consoleExe, "-sysmon-tune")
                        {
                            UseShellExecute = true
                        });
                        return;
                    }
                }

                if (File.Exists(configPath))
                {
                    Process.Start(new ProcessStartInfo("notepad.exe", "\"" + configPath + "\"")
                    {
                        UseShellExecute = true
                    });
                }
                else
                {
                    OpenLogsFolder();
                }
            }
            catch (Exception ex)
            {
                Program.WriteNotifierLog("Failed to open Sysmon tuning config: " + ex.Message);
            }
        }

        private static string GetConsoleExePath()
        {
            return Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "PSP_Console.exe");
        }

        private static string TruncateTooltip(string text)
        {
            if (string.IsNullOrEmpty(text))
            {
                return "Personal Security Product";
            }

            return text.Length <= MaxNotifyIconTextLength
                ? text
                : text.Substring(0, MaxNotifyIconTextLength - 3) + "...";
        }

        protected override void ExitThreadCore()
        {
            CleanupResources();
            base.ExitThreadCore();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                CleanupResources();
            }
            base.Dispose(disposing);
        }

        private void CleanupResources()
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;

            try { SystemEvents.SessionEnding -= OnSessionEnding; } catch { }

            try
            {
                if (_uiSyncTimer != null)
                {
                    _uiSyncTimer.Stop();
                    _uiSyncTimer.Dispose();
                }
            }
            catch { }

            try
            {
                if (_alertPollTimer != null)
                {
                    _alertPollTimer.Dispose();
                }
            }
            catch { }

            try
            {
                if (_healthPollTimer != null)
                {
                    _healthPollTimer.Dispose();
                }
            }
            catch { }

            try
            {
                if (_alertsWatcher != null)
                {
                    _alertsWatcher.EnableRaisingEvents = false;
                    _alertsWatcher.Dispose();
                }
            }
            catch { }

            try
            {
                if (_notifyIcon != null)
                {
                    _notifyIcon.Visible = false;
                    _notifyIcon.Dispose();
                }
            }
            catch { }

            try
            {
                if (_contextMenu != null)
                {
                    _contextMenu.Dispose();
                }
            }
            catch { }

            try { _boldMenuFont?.Dispose(); } catch { }
            try { _greenIcon?.Dispose(); } catch { }
            try { _yellowIcon?.Dispose(); } catch { }
            try { _redIcon?.Dispose(); } catch { }
        }
    }
}
