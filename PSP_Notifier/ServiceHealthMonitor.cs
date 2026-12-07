using System;
using System.ComponentModel;
using System.Diagnostics;
using System.ServiceProcess;

namespace PSP_Notifier
{
    internal enum PspHealthLevel
    {
        Healthy,
        Warning,
        Error
    }

    internal sealed class PspHealthSnapshot
    {
        public PspHealthLevel Level { get; set; }
        public string StatusLabel { get; set; }
        public string TooltipText { get; set; }
        public bool IsServiceInstalled { get; set; }
        public ServiceControllerStatus? ServiceStatus { get; set; }
        public bool IsConsoleProcessRunning { get; set; }
        public DateTime CheckedAt { get; set; }

        public bool HasMeaningfulChangeFrom(PspHealthSnapshot other)
        {
            if (other == null)
            {
                return true;
            }

            return Level != other.Level
                || !string.Equals(StatusLabel, other.StatusLabel, StringComparison.Ordinal)
                || IsServiceInstalled != other.IsServiceInstalled
                || ServiceStatus != other.ServiceStatus
                || IsConsoleProcessRunning != other.IsConsoleProcessRunning;
        }
    }

    internal static class ServiceHealthMonitor
    {
        public const string ServiceName = "PSPService";
        public const string ConsoleProcessName = "PSP_Console";

        public static PspHealthSnapshot CheckHealth(bool alertPipelineHealthy)
        {
            bool isInstalled = false;
            ServiceControllerStatus? serviceStatus = null;
            bool queryError = false;

            try
            {
                using (ServiceController sc = new ServiceController(ServiceName))
                {
                    serviceStatus = sc.Status;
                    isInstalled = true;
                }
            }
            catch (InvalidOperationException)
            {
                // Service is not installed on this machine
                isInstalled = false;
            }
            catch (Win32Exception)
            {
                queryError = true;
            }
            catch
            {
                queryError = true;
            }

            bool isConsoleRunning = IsProcessRunning(ConsoleProcessName);

            PspHealthSnapshot snapshot = new PspHealthSnapshot
            {
                IsServiceInstalled = isInstalled,
                ServiceStatus = serviceStatus,
                IsConsoleProcessRunning = isConsoleRunning,
                CheckedAt = DateTime.Now
            };

            if (isInstalled && serviceStatus.HasValue)
            {
                switch (serviceStatus.Value)
                {
                    case ServiceControllerStatus.Running:
                        if (alertPipelineHealthy)
                        {
                            snapshot.Level = PspHealthLevel.Healthy;
                            snapshot.StatusLabel = "Running (Windows Service)";
                            snapshot.TooltipText = "PSP: Running (Windows Service)";
                        }
                        else
                        {
                            snapshot.Level = PspHealthLevel.Warning;
                            snapshot.StatusLabel = "Service Running (Alert Queue Error)";
                            snapshot.TooltipText = "PSP: Running (Alert Queue Error)";
                        }
                        return snapshot;

                    case ServiceControllerStatus.StartPending:
                    case ServiceControllerStatus.ContinuePending:
                        snapshot.Level = PspHealthLevel.Warning;
                        snapshot.StatusLabel = "Service Starting...";
                        snapshot.TooltipText = "PSP: Service Starting...";
                        return snapshot;

                    case ServiceControllerStatus.StopPending:
                    case ServiceControllerStatus.PausePending:
                        snapshot.Level = PspHealthLevel.Warning;
                        snapshot.StatusLabel = "Service Stopping...";
                        snapshot.TooltipText = "PSP: Service Stopping...";
                        return snapshot;

                    case ServiceControllerStatus.Paused:
                        if (isConsoleRunning)
                        {
                            snapshot.Level = alertPipelineHealthy ? PspHealthLevel.Healthy : PspHealthLevel.Warning;
                            snapshot.StatusLabel = alertPipelineHealthy ? "Running (Console Mode)" : "Console Mode (Alert Queue Error)";
                            snapshot.TooltipText = alertPipelineHealthy ? "PSP: Running (Console Mode)" : "PSP: Console Mode (Alert Error)";
                        }
                        else
                        {
                            snapshot.Level = PspHealthLevel.Error;
                            snapshot.StatusLabel = "Service Paused";
                            snapshot.TooltipText = "PSP: Service Paused";
                        }
                        return snapshot;

                    case ServiceControllerStatus.Stopped:
                    default:
                        if (isConsoleRunning)
                        {
                            snapshot.Level = alertPipelineHealthy ? PspHealthLevel.Healthy : PspHealthLevel.Warning;
                            snapshot.StatusLabel = alertPipelineHealthy ? "Running (Console Mode)" : "Console Mode (Alert Queue Error)";
                            snapshot.TooltipText = alertPipelineHealthy ? "PSP: Running (Console Mode)" : "PSP: Console Mode (Alert Error)";
                        }
                        else
                        {
                            snapshot.Level = PspHealthLevel.Error;
                            snapshot.StatusLabel = "Service Stopped";
                            snapshot.TooltipText = "PSP: Service Stopped";
                        }
                        return snapshot;
                }
            }

            if (isConsoleRunning)
            {
                snapshot.Level = alertPipelineHealthy ? PspHealthLevel.Healthy : PspHealthLevel.Warning;
                snapshot.StatusLabel = alertPipelineHealthy ? "Running (Console Mode)" : "Console Mode (Alert Queue Error)";
                snapshot.TooltipText = alertPipelineHealthy ? "PSP: Running (Console Mode)" : "PSP: Console Mode (Alert Error)";
                return snapshot;
            }

            if (queryError)
            {
                snapshot.Level = PspHealthLevel.Warning;
                snapshot.StatusLabel = "Status Unknown (Service Query Failed)";
                snapshot.TooltipText = "PSP: Status Unknown";
                return snapshot;
            }

            snapshot.Level = PspHealthLevel.Error;
            snapshot.StatusLabel = "Not Running";
            snapshot.TooltipText = "PSP: Not Running";
            return snapshot;
        }

        private static bool IsProcessRunning(string processName)
        {
            Process[] processes = null;
            try
            {
                processes = Process.GetProcessesByName(processName);
                foreach (Process proc in processes)
                {
                    try
                    {
                        if (!proc.HasExited)
                        {
                            return true;
                        }
                    }
                    catch (Win32Exception)
                    {
                        // Elevated / SYSTEM process exists even if HasExited access is denied
                        return true;
                    }
                    catch
                    {
                    }
                }
            }
            catch
            {
            }
            finally
            {
                if (processes != null)
                {
                    foreach (Process proc in processes)
                    {
                        try { proc.Dispose(); } catch { }
                    }
                }
            }

            return false;
        }
    }
}
