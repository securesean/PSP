using Microsoft.Win32;
using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.ServiceProcess;

namespace PSP_Console
{
    public static class ServiceManager
    {
        private const string RunRegistryPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
        private const string RunValueName = "PSP_Notifier";
        private const string InstallDirectoryName = "PSP";

        public static string GetConsoleExePath()
        {
            return Assembly.GetExecutingAssembly().Location;
        }

        public static string GetNotifierExePath()
        {
            string baseDir = Path.GetDirectoryName(GetConsoleExePath());
            return Path.Combine(baseDir, "PSP_Notifier.exe");
        }

        public static string GetInstallDirectory()
        {
            string programFiles = null;
            if (Environment.Is64BitOperatingSystem)
            {
                programFiles = Environment.GetEnvironmentVariable("ProgramW6432");
            }
            if (string.IsNullOrWhiteSpace(programFiles))
            {
                programFiles = Environment.GetEnvironmentVariable("ProgramFiles");
            }
            if (string.IsNullOrWhiteSpace(programFiles))
            {
                programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            }

            return Path.Combine(programFiles, InstallDirectoryName);
        }

        public static string GetInstalledConsoleExePath()
        {
            return Path.Combine(GetInstallDirectory(), Path.GetFileName(GetConsoleExePath()));
        }

        public static string GetInstalledNotifierExePath()
        {
            return Path.Combine(GetInstallDirectory(), "PSP_Notifier.exe");
        }

        public static bool InstallService()
        {
            try
            {
                ToastHelper.EnsureAlertDirectories();

                string sourceExePath = GetConsoleExePath();
                string sourceDir = Path.GetDirectoryName(sourceExePath);
                string installDir = GetInstallDirectory();
                string installedExePath = GetInstalledConsoleExePath();
                string installedNotifierPath = GetInstalledNotifierExePath();

                Helper.WriteToLog("Installing Windows Service '" + PSPService.ServiceNameConst + "'...");
                Helper.WriteToLog("Source directory: " + sourceDir);
                Helper.WriteToLog("Install directory: " + installDir);

                // If service already exists, stop and delete it first so installed binaries are unlocked and binPath updates cleanly
                if (IsServiceInstalled())
                {
                    Helper.WriteToLog("Existing service found. Stopping and updating configuration...");
                    StopServiceAndWait();
                    RunScCommand("delete " + PSPService.ServiceNameConst);
                    System.Threading.Thread.Sleep(1000);
                }

                // Stop any running PSP_Notifier processes before copying updated files into the install directory
                StopNotifierProcesses();

                // Create the installation directory in Program Files and copy the binary and all local files (dependencies)
                CopyLocalFilesToInstallDirectory(sourceDir, installDir);

                if (!File.Exists(installedExePath))
                {
                    Helper.WriteToLog("Installed service executable was not found at " + installedExePath, "ERROR");
                    return false;
                }

                Helper.WriteToLog("Service executable: " + installedExePath);
                Helper.WriteToLog("User-mode notifier executable: " + installedNotifierPath);

                string binPathArg = "\\\"" + installedExePath + "\\\" --service";
                string createOutput = RunScCommand("create " + PSPService.ServiceNameConst + " binPath= \"" + binPathArg + "\" start= auto DisplayName= \"" + PSPService.DisplayNameConst + "\"");
                Helper.WriteToLog("sc create: " + createOutput.Trim(), "OUTPUT");

                if (!IsServiceInstalled())
                {
                    Helper.WriteToLog("Failed to install Windows Service '" + PSPService.ServiceNameConst + "'.", "ERROR");
                    return false;
                }

                RunScCommand("description " + PSPService.ServiceNameConst + " \"Personal Security Product - Monitors Windows Security Event Logs and alerts on suspicious activity.\"");

                // Register user-mode toast agent in HKLM Run so it starts on logon for interactive users
                if (File.Exists(installedNotifierPath))
                {
                    using (RegistryKey key = Registry.LocalMachine.OpenSubKey(RunRegistryPath, true))
                    {
                        if (key != null)
                        {
                            key.SetValue(RunValueName, "\"" + installedNotifierPath + "\"", RegistryValueKind.String);
                            Helper.WriteToLog("Registered user-mode toast agent in HKLM\\" + RunRegistryPath + " -> " + installedNotifierPath, "OUTPUT");
                        }
                    }
                }
                else
                {
                    Helper.WriteToLog("Warning: PSP_Notifier.exe was not found at " + installedNotifierPath, "ERROR");
                }

                // Start the Windows Service and wait for it to reach Running
                string startOutput = StartServiceAndWait();
                Helper.WriteToLog("sc start: " + startOutput.Trim(), "OUTPUT");

                // After files and service are successfully installed, ensure the user-mode notifier is started from the installation directory
                if (File.Exists(installedNotifierPath))
                {
                    EnsureUserModeNotifierRunning(installedNotifierPath);
                }

                return true;
            }
            catch (Exception ex)
            {
                Helper.WriteToLog("Failed to install service: " + ex.Message, "ERROR");
                return false;
            }
        }

        public static bool UninstallService()
        {
            try
            {
                Helper.WriteToLog("Uninstalling Windows Service '" + PSPService.ServiceNameConst + "'...");

                if (IsServiceInstalled())
                {
                    string stopOutput = StopServiceAndWait();
                    if (!string.IsNullOrWhiteSpace(stopOutput))
                    {
                        Helper.WriteToLog("sc stop: " + stopOutput.Trim());
                    }

                    string deleteOutput = RunScCommand("delete " + PSPService.ServiceNameConst);
                    Helper.WriteToLog("sc delete: " + deleteOutput.Trim(), "OUTPUT");
                }
                else
                {
                    Helper.WriteToLog("Service '" + PSPService.ServiceNameConst + "' is not currently installed.");
                }

                // Remove HKLM Run entry
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(RunRegistryPath, true))
                {
                    if (key != null && key.GetValue(RunValueName) != null)
                    {
                        key.DeleteValue(RunValueName, false);
                        Helper.WriteToLog("Removed user-mode toast agent from HKLM\\" + RunRegistryPath, "OUTPUT");
                    }
                }

                // Stop running PSP_Notifier processes and wait for them to exit so file handles are released
                StopNotifierProcesses();

                // Delete all installed files from the Program Files installation directory
                DeleteInstallDirectory(GetInstallDirectory());

                return true;
            }
            catch (Exception ex)
            {
                Helper.WriteToLog("Failed to uninstall service: " + ex.Message, "ERROR");
                return false;
            }
        }

        private static string NormalizeDirectoryPath(string path)
        {
            return Path.GetFullPath(path).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        }

        private static bool AreSameDirectory(string dirA, string dirB)
        {
            return string.Equals(
                NormalizeDirectoryPath(dirA),
                NormalizeDirectoryPath(dirB),
                StringComparison.OrdinalIgnoreCase);
        }

        private static bool IsPathInsideDirectory(string filePath, string dirPath)
        {
            string normalizedFile = Path.GetFullPath(filePath);
            string normalizedDir = NormalizeDirectoryPath(dirPath) + Path.DirectorySeparatorChar;
            return normalizedFile.StartsWith(normalizedDir, StringComparison.OrdinalIgnoreCase);
        }

        private static string StartServiceAndWait(int timeoutMs = 15000)
        {
            string startOutput = RunScCommand("start " + PSPService.ServiceNameConst);
            try
            {
                using (ServiceController sc = new ServiceController(PSPService.ServiceNameConst))
                {
                    sc.Refresh();
                    if (sc.Status != ServiceControllerStatus.Running)
                    {
                        sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromMilliseconds(timeoutMs));
                    }
                }
            }
            catch
            {
            }

            return startOutput;
        }

        private static string StopServiceAndWait(int timeoutMs = 15000)
        {
            string stopOutput = RunScCommand("stop " + PSPService.ServiceNameConst);
            try
            {
                using (ServiceController sc = new ServiceController(PSPService.ServiceNameConst))
                {
                    sc.Refresh();
                    if (sc.Status != ServiceControllerStatus.Stopped)
                    {
                        sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromMilliseconds(timeoutMs));
                    }
                }
            }
            catch
            {
                System.Threading.Thread.Sleep(1500);
            }

            // Allow the stopped service process a moment to release file handles
            System.Threading.Thread.Sleep(500);
            return stopOutput;
        }

        private static void StopNotifierProcesses()
        {
            foreach (Process proc in Process.GetProcessesByName("PSP_Notifier"))
            {
                try
                {
                    if (!proc.HasExited)
                    {
                        proc.Kill();
                        proc.WaitForExit(5000);
                    }
                }
                catch
                {
                }
                finally
                {
                    proc.Dispose();
                }
            }
        }

        private static void CopyLocalFilesToInstallDirectory(string sourceDir, string installDir)
        {
            if (!Directory.Exists(installDir))
            {
                Directory.CreateDirectory(installDir);
                Helper.WriteToLog("Created installation directory: " + installDir, "OUTPUT");
            }

            if (AreSameDirectory(sourceDir, installDir))
            {
                Helper.WriteToLog("Already running from installation directory; skipping file copy.");
                return;
            }

            string[] sourceFiles = Directory.GetFiles(sourceDir);
            int copiedCount = 0;
            foreach (string sourceFile in sourceFiles)
            {
                string fileName = Path.GetFileName(sourceFile);
                string destFile = Path.Combine(installDir, fileName);
                CopyFileWithRetry(sourceFile, destFile);
                copiedCount++;
            }

            Helper.WriteToLog("Copied " + copiedCount + " file(s) to " + installDir, "OUTPUT");
        }

        private static void CopyFileWithRetry(string sourceFile, string destFile, int maxAttempts = 10, int delayMs = 500)
        {
            for (int attempt = 1; attempt <= maxAttempts; attempt++)
            {
                try
                {
                    if (File.Exists(destFile))
                    {
                        File.SetAttributes(destFile, FileAttributes.Normal);
                    }
                    File.Copy(sourceFile, destFile, true);
                    return;
                }
                catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
                {
                    if (attempt == maxAttempts)
                    {
                        throw;
                    }
                    System.Threading.Thread.Sleep(delayMs);
                }
            }
        }

        private static void DeleteInstallDirectory(string installDir)
        {
            if (string.IsNullOrWhiteSpace(installDir))
            {
                return;
            }

            string normalizedDir = NormalizeDirectoryPath(installDir);
            string dirName = Path.GetFileName(normalizedDir);
            string rootPath = Path.GetPathRoot(normalizedDir);
            if (string.Equals(normalizedDir, rootPath?.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar), StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(dirName, InstallDirectoryName, StringComparison.OrdinalIgnoreCase))
            {
                Helper.WriteToLog("Refusing to delete unexpected installation path: " + installDir, "ERROR");
                return;
            }

            if (!Directory.Exists(normalizedDir))
            {
                Helper.WriteToLog("Installation directory does not exist: " + normalizedDir);
                return;
            }

            bool runningFromInstallDir = IsPathInsideDirectory(GetConsoleExePath(), normalizedDir);
            bool hasLockedFiles = false;
            int deletedCount = 0;

            string[] files = Directory.GetFiles(normalizedDir, "*", SearchOption.AllDirectories);
            foreach (string file in files)
            {
                if (DeleteFileWithRetry(file, runningFromInstallDir ? 1 : 10, 500))
                {
                    deletedCount++;
                }
                else
                {
                    hasLockedFiles = true;
                }
            }

            // Remove any subdirectories bottom-up
            string[] subDirs = Directory.GetDirectories(normalizedDir, "*", SearchOption.AllDirectories);
            Array.Sort(subDirs, (a, b) => b.Length.CompareTo(a.Length));
            foreach (string subDir in subDirs)
            {
                try
                {
                    Directory.Delete(subDir, false);
                }
                catch
                {
                    hasLockedFiles = true;
                }
            }

            if (!hasLockedFiles)
            {
                try
                {
                    Directory.Delete(normalizedDir, true);
                    Helper.WriteToLog("Deleted " + deletedCount + " file(s) and removed installation directory: " + normalizedDir, "OUTPUT");
                    return;
                }
                catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
                {
                    hasLockedFiles = true;
                }
            }

            if (deletedCount > 0)
            {
                Helper.WriteToLog("Deleted " + deletedCount + " file(s) from " + normalizedDir, "OUTPUT");
            }

            if (hasLockedFiles)
            {
                Helper.WriteToLog("Scheduling cleanup of remaining in-use files in " + normalizedDir + " after exit...", "OUTPUT");
                ScheduleDeferredDirectoryCleanup(normalizedDir);
            }
        }

        private static bool DeleteFileWithRetry(string filePath, int maxAttempts, int delayMs)
        {
            for (int attempt = 1; attempt <= maxAttempts; attempt++)
            {
                try
                {
                    if (!File.Exists(filePath))
                    {
                        return true;
                    }
                    File.SetAttributes(filePath, FileAttributes.Normal);
                    File.Delete(filePath);
                    return true;
                }
                catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
                {
                    if (attempt == maxAttempts)
                    {
                        return false;
                    }
                    System.Threading.Thread.Sleep(delayMs);
                }
            }
            return false;
        }

        private static void ScheduleDeferredDirectoryCleanup(string installDir)
        {
            try
            {
                string cmdPath = Environment.GetEnvironmentVariable("ComSpec");
                if (string.IsNullOrWhiteSpace(cmdPath))
                {
                    cmdPath = Path.Combine(Environment.SystemDirectory, "cmd.exe");
                }

                string escapedDir = installDir.Replace("\"", "");
                string args = "/c for /L %i in (1,1,10) do (if exist \"" + escapedDir + "\" (ping -n 2 127.0.0.1 >nul & rd /s /q \"" + escapedDir + "\" 2>nul))";

                ProcessStartInfo psi = new ProcessStartInfo(cmdPath, args)
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    WindowStyle = ProcessWindowStyle.Hidden,
                    WorkingDirectory = Environment.GetFolderPath(Environment.SpecialFolder.Windows)
                };
                Process.Start(psi);
            }
            catch (Exception ex)
            {
                Helper.WriteToLog("Failed to schedule deferred cleanup of " + installDir + ": " + ex.Message, "ERROR");
            }
        }

        public static bool IsServiceInstalled()
        {
            try
            {
                ServiceController[] services = ServiceController.GetServices();
                foreach (ServiceController service in services)
                {
                    if (string.Equals(service.ServiceName, PSPService.ServiceNameConst, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
            }
            catch
            {
            }
            return false;
        }

        private static string RunScCommand(string arguments)
        {
            Process p = new Process();
            p.StartInfo.FileName = "sc.exe";
            p.StartInfo.Arguments = arguments;
            p.StartInfo.UseShellExecute = false;
            p.StartInfo.RedirectStandardOutput = true;
            p.StartInfo.RedirectStandardError = true;
            p.StartInfo.CreateNoWindow = true;
            p.Start();
            string output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
            p.WaitForExit(10000);
            return output;
        }

        public static void EnsureUserModeNotifierRunning(string notifierPathOverride = null)
        {
            try
            {
                string notifierPath = string.IsNullOrWhiteSpace(notifierPathOverride)
                    ? GetNotifierExePath()
                    : notifierPathOverride;
                if (!File.Exists(notifierPath))
                {
                    return;
                }

                int currentSessionId = Process.GetCurrentProcess().SessionId;
                bool isInteractiveSession = Environment.UserInteractive && currentSessionId > 0;

                Process[] existing = Process.GetProcessesByName("PSP_Notifier");
                try
                {
                    foreach (Process proc in existing)
                    {
                        try
                        {
                            bool matchingSession = isInteractiveSession
                                ? proc.SessionId == currentSessionId
                                : proc.SessionId > 0;
                            if (matchingSession && !proc.HasExited)
                            {
                                return; // Already running in an interactive user session
                            }
                        }
                        catch
                        {
                        }
                    }
                }
                finally
                {
                    foreach (Process proc in existing)
                    {
                        try { proc.Dispose(); } catch { }
                    }
                }

                if (isInteractiveSession)
                {
                    ProcessStartInfo psi = new ProcessStartInfo(notifierPath)
                    {
                        UseShellExecute = true,
                        WindowStyle = ProcessWindowStyle.Hidden,
                        WorkingDirectory = Path.GetDirectoryName(notifierPath)
                    };
                    using (Process started = Process.Start(psi))
                    {
                        Helper.WriteToLog("Started user-mode notifier: " + notifierPath + (started != null ? " (PID " + started.Id + ")" : ""), "OUTPUT");
                    }
                }
                else
                {
                    // Running in Session 0 (Windows Service): spawn PSP_Notifier into active console user session
                    LaunchProcessInActiveUserSession(notifierPath);
                }
            }
            catch (Exception ex)
            {
                Helper.WriteToLog("Could not start user-mode notifier: " + ex.Message, "ERROR");
            }
        }

        #region Win32 Session 0 -> Interactive User Session Process Launch

        [DllImport("kernel32.dll")]
        private static extern uint WTSGetActiveConsoleSessionId();

        [DllImport("wtsapi32.dll", SetLastError = true)]
        private static extern bool WTSQueryUserToken(uint sessionId, out IntPtr Token);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool DuplicateTokenEx(
            IntPtr ExistingTokenHandle,
            uint dwDesiredAccess,
            IntPtr lpThreadAttributes,
            int TokenType,
            int ImpersonationLevel,
            out IntPtr DuplicateTokenHandle);

        [DllImport("userenv.dll", SetLastError = true)]
        private static extern bool CreateEnvironmentBlock(out IntPtr lpEnvironment, IntPtr hToken, bool bInherit);

        [DllImport("userenv.dll", SetLastError = true)]
        private static extern bool DestroyEnvironmentBlock(IntPtr lpEnvironment);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CreateProcessAsUser(
            IntPtr hToken,
            string lpApplicationName,
            string lpCommandLine,
            IntPtr lpProcessAttributes,
            IntPtr lpThreadAttributes,
            bool bInheritHandles,
            uint dwCreationFlags,
            IntPtr lpEnvironment,
            string lpCurrentDirectory,
            ref STARTUPINFO lpStartupInfo,
            out PROCESS_INFORMATION lpProcessInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hSnapshot);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct STARTUPINFO
        {
            public int cb;
            public string lpReserved;
            public string lpDesktop;
            public string lpTitle;
            public int dwX;
            public int dwY;
            public int dwXSize;
            public int dwYSize;
            public int dwXCountChars;
            public int dwYCountChars;
            public int dwFillAttribute;
            public int dwFlags;
            public short wShowWindow;
            public short cbReserved2;
            public IntPtr lpReserved2;
            public IntPtr hStdInput;
            public IntPtr hStdOutput;
            public IntPtr hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PROCESS_INFORMATION
        {
            public IntPtr hProcess;
            public IntPtr hThread;
            public int dwProcessId;
            public int dwThreadId;
        }

        private const uint MAXIMUM_ALLOWED = 0x02000000;
        private const int SecurityIdentification = 1;
        private const int TokenPrimary = 1;
        private const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
        private const uint CREATE_NO_WINDOW = 0x08000000;

        public static void OpenUrlOrFileInUserSession(string urlOrFilePath)
        {
            try
            {
                string explorerPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");
                if (Environment.UserInteractive && Process.GetCurrentProcess().SessionId > 0)
                {
                    Process.Start(new ProcessStartInfo(explorerPath, "\"" + urlOrFilePath + "\"")
                    {
                        UseShellExecute = false
                    });
                }
                else
                {
                    LaunchProcessInActiveUserSession(explorerPath, "\"" + explorerPath + "\" \"" + urlOrFilePath + "\"", false);
                }
            }
            catch (Exception ex)
            {
                Helper.WriteToLog("Failed to open URL/file in user session: " + ex.Message, "ERROR");
            }
        }

        private static void LaunchProcessInActiveUserSession(string exePath, string customCmdLine = null, bool noWindow = true)
        {
            uint sessionId = WTSGetActiveConsoleSessionId();
            if (sessionId == 0xFFFFFFFF || sessionId == 0)
            {
                return;
            }

            IntPtr userToken = IntPtr.Zero;
            IntPtr primaryToken = IntPtr.Zero;
            IntPtr envBlock = IntPtr.Zero;

            try
            {
                if (!WTSQueryUserToken(sessionId, out userToken))
                {
                    return;
                }

                if (!DuplicateTokenEx(userToken, MAXIMUM_ALLOWED, IntPtr.Zero, SecurityIdentification, TokenPrimary, out primaryToken))
                {
                    return;
                }

                CreateEnvironmentBlock(out envBlock, primaryToken, false);

                STARTUPINFO si = new STARTUPINFO();
                si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
                si.lpDesktop = @"winsta0\default";

                PROCESS_INFORMATION pi;
                uint flags = CREATE_UNICODE_ENVIRONMENT | (noWindow ? CREATE_NO_WINDOW : 0);
                string cmdLine = customCmdLine ?? ("\"" + exePath + "\"");

                if (CreateProcessAsUser(
                    primaryToken,
                    exePath,
                    cmdLine,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    false,
                    flags,
                    envBlock,
                    Path.GetDirectoryName(exePath),
                    ref si,
                    out pi))
                {
                    if (pi.hProcess != IntPtr.Zero) CloseHandle(pi.hProcess);
                    if (pi.hThread != IntPtr.Zero) CloseHandle(pi.hThread);
                    Helper.WriteToLog("Launched " + Path.GetFileName(exePath) + " into active user session " + sessionId + " (PID " + pi.dwProcessId + ")");
                }
            }
            finally
            {
                if (envBlock != IntPtr.Zero) DestroyEnvironmentBlock(envBlock);
                if (primaryToken != IntPtr.Zero) CloseHandle(primaryToken);
                if (userToken != IntPtr.Zero) CloseHandle(userToken);
            }
        }

        #endregion
    }
}
