using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace PSP_Console
{
    public static class AuthenticodeVerifier
    {
        private static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);

        // WINTRUST_ACTION_GENERIC_VERIFY_V2: {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
        private static readonly Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 =
            new Guid(0x00aac56b, 0xcd44, 0x11d0, 0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee);

        // DRIVER_ACTION_VERIFY: {F750E6C3-38EE-11D1-85E5-00C04FC295EE}
        private static readonly Guid DRIVER_ACTION_VERIFY =
            new Guid(0xf750e6c3, 0x38ee, 0x11d1, 0x85, 0xe5, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee);

        private const uint WTD_UI_NONE = 2;
        private const uint WTD_REVOKE_NONE = 0;
        private const uint WTD_CHOICE_FILE = 1;
        private const uint WTD_CHOICE_CATALOG = 2;
        private const uint WTD_STATEACTION_VERIFY = 1;
        private const uint WTD_STATEACTION_CLOSE = 2;
        private const uint WTD_REVOCATION_CHECK_NONE = 0x00000010;
        private const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000;

        private const uint TRUST_E_NOSIGNATURE = 0x800B0100;
        private const uint TRUST_E_PROVIDER_UNKNOWN = 0x800B0001;
        private const uint TRUST_E_SUBJECT_FORM_UNKNOWN = 0x800B0003;

        [StructLayout(LayoutKind.Sequential)]
        private struct WINTRUST_FILE_INFO
        {
            public uint cbStruct;
            public IntPtr pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WINTRUST_CATALOG_INFO
        {
            public uint cbStruct;
            public uint dwCatalogVersion;
            public IntPtr pcwszCatalogFilePath;
            public IntPtr pcwszMemberTag;
            public IntPtr pcwszMemberFilePath;
            public IntPtr hMemberFile;
            public IntPtr pbCalculatedFileHash;
            public uint cbCalculatedFileHash;
            public IntPtr pcCatalogContext;
            public IntPtr hCatAdmin;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WINTRUST_DATA
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pChoice;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
            public IntPtr pSignatureSettings;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct CATALOG_INFO
        {
            public uint cbStruct;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string wszCatalogFile;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct CRYPT_PROVIDER_CERT_HEADER
        {
            public uint cbStruct;
            public IntPtr pCert;
            public int fCommercial;
            public int fTrustedRoot;
            public int fSelfSigned;
        }

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern uint WinVerifyTrust(
            IntPtr hWnd,
            ref Guid pgActionID,
            ref WINTRUST_DATA pWVTData);

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
        private static extern IntPtr WTHelperProvDataFromStateData(IntPtr hStateData);

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
        private static extern IntPtr WTHelperGetProvSignerFromChain(
            IntPtr pProvData,
            uint idxSigner,
            [MarshalAs(UnmanagedType.Bool)] bool fCounterSigner,
            uint idxCounterSigner);

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
        private static extern IntPtr WTHelperGetProvCertFromChain(
            IntPtr pSgnr,
            uint idxCert);

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptCATAdminAcquireContext2(
            out IntPtr phCatAdmin,
            ref Guid pgSubsystem,
            [MarshalAs(UnmanagedType.LPWStr)] string pwszHashAlgorithm,
            IntPtr pStrongHashPolicy,
            uint dwFlags);

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptCATAdminCalcHashFromFileHandle2(
            IntPtr hCatAdmin,
            IntPtr hFile,
            ref uint pcbHash,
            byte[] pbHash,
            uint dwFlags);

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
        private static extern IntPtr CryptCATAdminEnumCatalogFromHash(
            IntPtr hCatAdmin,
            byte[] pbHash,
            uint cbHash,
            uint dwFlags,
            ref IntPtr phPrevCatInfo);

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptCATCatalogInfoFromContext(
            IntPtr hCatInfo,
            ref CATALOG_INFO psCatInfo,
            uint dwFlags);

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptCATAdminReleaseCatalogContext(
            IntPtr hCatAdmin,
            IntPtr hCatInfo,
            uint dwFlags);

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptCATAdminReleaseContext(
            IntPtr hCatAdmin,
            uint dwFlags);

        /// <summary>
        /// Resolves a Windows Service ImagePath / ServiceFileName command line to an existing binary path
        /// and returns true only if the binary has a valid Authenticode (embedded or Windows catalog)
        /// signature issued to Microsoft Corporation and chained to a Microsoft Root CA.
        /// Fails closed (returns false) if the binary cannot be resolved, does not exist, or is untrusted.
        /// </summary>
        public static bool IsServiceBinarySignedByMicrosoft(string rawServiceFileName, out string resolvedPath, out string signerSubject)
        {
            resolvedPath = null;
            signerSubject = null;

            try
            {
                resolvedPath = ResolveServiceBinaryPath(rawServiceFileName);
                if (string.IsNullOrEmpty(resolvedPath))
                {
                    return false;
                }

                return IsSignedByMicrosoft(resolvedPath, out signerSubject);
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Parses a Windows service binary path (which may be quoted, unquoted with spaces/arguments,
        /// contain environment variables, or use NT prefixes like \??\ or \SystemRoot\ or relative System32\...)
        /// into an existing file path on disk. Uses left-to-right scanning for unquoted paths to match
        /// Windows CreateProcess / SCM resolution order.
        /// </summary>
        public static string ResolveServiceBinaryPath(string rawCommandLine)
        {
            if (string.IsNullOrWhiteSpace(rawCommandLine))
            {
                return null;
            }

            string trimmed = rawCommandLine.Trim();

            // 1. Quoted executable path: "C:\Path With Spaces\svc.exe" -args
            if (trimmed.StartsWith("\"", StringComparison.Ordinal))
            {
                int closingQuote = trimmed.IndexOf('"', 1);
                if (closingQuote <= 1)
                {
                    return null;
                }

                string quotedCandidate = trimmed.Substring(1, closingQuote - 1).Trim();
                return TryResolveCandidate(quotedCandidate);
            }

            // 2. Unquoted path: scan left-to-right across space boundaries (matching SCM/CreateProcess behavior)
            //    so an unquoted-path hijack binary (e.g. C:\Program.exe) is resolved before a later signed target.
            int searchIdx = 0;
            while (searchIdx < trimmed.Length)
            {
                int spaceIdx = trimmed.IndexOf(' ', searchIdx);
                string candidate = spaceIdx >= 0 ? trimmed.Substring(0, spaceIdx) : trimmed;

                string resolved = TryResolveCandidate(candidate);
                if (resolved != null)
                {
                    return resolved;
                }

                if (spaceIdx < 0)
                {
                    break;
                }

                searchIdx = spaceIdx + 1;
                while (searchIdx < trimmed.Length && trimmed[searchIdx] == ' ')
                {
                    searchIdx++;
                }
            }

            return null;
        }

        private static string TryResolveCandidate(string rawCandidate)
        {
            if (string.IsNullOrWhiteSpace(rawCandidate))
            {
                return null;
            }

            string normalized = NormalizeServicePathPrefix(rawCandidate.Trim());
            if (string.IsNullOrEmpty(normalized))
            {
                return null;
            }

            foreach (string expanded in ExpandCandidateVariants(normalized))
            {
                string existing = TryResolveExistingFile(expanded);
                if (existing != null)
                {
                    return existing;
                }

                if (!HasFileExtension(expanded))
                {
                    string withExe = TryResolveExistingFile(expanded + ".exe");
                    if (withExe != null)
                    {
                        return withExe;
                    }
                }
            }

            return null;
        }

        private static string NormalizeServicePathPrefix(string path)
        {
            string p = path;

            // Strip NT Win32 device namespace prefixes (\??\ and \\?\)
            if (p.StartsWith(@"\??\", StringComparison.Ordinal))
            {
                p = p.Substring(4);
            }
            else if (p.StartsWith(@"\\?\", StringComparison.Ordinal))
            {
                p = p.Substring(4);
            }

            // Map \SystemRoot\ to %SystemRoot%\
            string windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (p.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
            {
                p = Path.Combine(windowsDir, p.Substring(@"\SystemRoot\".Length));
            }
            else if (p.StartsWith(@"System32\", StringComparison.OrdinalIgnoreCase) ||
                     p.StartsWith(@"SysWOW64\", StringComparison.OrdinalIgnoreCase))
            {
                // SCM driver paths are commonly relative to %SystemRoot% (e.g. system32\drivers\foo.sys)
                p = Path.Combine(windowsDir, p);
            }

            return p;
        }

        private static IEnumerable<string> ExpandCandidateVariants(string path)
        {
            string primary = Environment.ExpandEnvironmentVariables(path);

            // On 64-bit Windows, SCM (services.exe) runs 64-bit so %ProgramFiles% expands to %ProgramW6432%.
            // If we are running as a 32-bit (WOW64) process, check the 64-bit Program Files path first.
            if (Environment.Is64BitOperatingSystem && !Environment.Is64BitProcess &&
                path.IndexOf("%ProgramFiles%", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                string programW6432 = Environment.GetEnvironmentVariable("ProgramW6432");
                if (!string.IsNullOrEmpty(programW6432))
                {
                    string altTemplate = ReplaceOrdinalIgnoreCase(path, "%ProgramFiles%", programW6432);
                    string altExpanded = Environment.ExpandEnvironmentVariables(altTemplate);
                    if (!string.Equals(altExpanded, primary, StringComparison.OrdinalIgnoreCase))
                    {
                        yield return altExpanded;
                    }
                }
            }

            yield return primary;
        }

        private static string TryResolveExistingFile(string candidatePath)
        {
            if (string.IsNullOrWhiteSpace(candidatePath))
            {
                return null;
            }

            // Do not attempt to verify remote UNC paths or malformed paths
            if (candidatePath.StartsWith(@"\\", StringComparison.Ordinal))
            {
                return null;
            }

            try
            {
                // On 64-bit OS in a 32-bit process, bypass WOW64 redirection to check the real 64-bit System32 binary first
                if (Environment.Is64BitOperatingSystem && !Environment.Is64BitProcess)
                {
                    string windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                    string system32Prefix = Path.Combine(windowsDir, "System32") + Path.DirectorySeparatorChar;
                    if (candidatePath.StartsWith(system32Prefix, StringComparison.OrdinalIgnoreCase))
                    {
                        string sysnativePath = Path.Combine(windowsDir, "Sysnative", candidatePath.Substring(system32Prefix.Length));
                        if (File.Exists(sysnativePath))
                        {
                            return sysnativePath;
                        }
                    }
                }

                if (File.Exists(candidatePath))
                {
                    return candidatePath;
                }
            }
            catch
            {
            }

            return null;
        }

        private static bool HasFileExtension(string path)
        {
            try
            {
                return !string.IsNullOrEmpty(Path.GetExtension(path));
            }
            catch
            {
                return true;
            }
        }

        private static string ReplaceOrdinalIgnoreCase(string input, string search, string replacement)
        {
            int idx = input.IndexOf(search, StringComparison.OrdinalIgnoreCase);
            if (idx < 0)
            {
                return input;
            }
            return input.Substring(0, idx) + replacement + input.Substring(idx + search.Length);
        }

        /// <summary>
        /// Cryptographically verifies the file's Authenticode signature (embedded PE signature or
        /// Windows catalog signature) via WinVerifyTrust and confirms the signer is Microsoft Corporation
        /// chaining to a Microsoft Root CA.
        /// </summary>
        public static bool IsSignedByMicrosoft(string filePath, out string signerSubject)
        {
            signerSubject = null;

            if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
            {
                return false;
            }

            uint embeddedStatus;
            bool embeddedVerified = VerifyEmbeddedSignature(filePath, out embeddedStatus, out signerSubject);
            if (embeddedVerified)
            {
                return true;
            }

            // Only fall back to Windows Catalog verification if the file has no embedded signature.
            // If an embedded signature was present and failed verification (e.g., tampered/untrusted), fail closed.
            if (embeddedStatus == TRUST_E_NOSIGNATURE ||
                embeddedStatus == TRUST_E_SUBJECT_FORM_UNKNOWN ||
                embeddedStatus == TRUST_E_PROVIDER_UNKNOWN)
            {
                return VerifyCatalogSignature(filePath, out signerSubject);
            }

            return false;
        }

        private static bool VerifyEmbeddedSignature(string filePath, out uint trustStatus, out string signerSubject)
        {
            trustStatus = TRUST_E_NOSIGNATURE;
            signerSubject = null;

            IntPtr pFilePath = IntPtr.Zero;
            IntPtr pFileInfo = IntPtr.Zero;
            WINTRUST_DATA trustData = new WINTRUST_DATA();
            Guid action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            bool stateOpened = false;

            try
            {
                pFilePath = Marshal.StringToHGlobalUni(filePath);
                WINTRUST_FILE_INFO fileInfo = new WINTRUST_FILE_INFO
                {
                    cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)),
                    pcwszFilePath = pFilePath,
                    hFile = IntPtr.Zero,
                    pgKnownSubject = IntPtr.Zero
                };

                pFileInfo = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
                Marshal.StructureToPtr(fileInfo, pFileInfo, false);

                trustData = new WINTRUST_DATA
                {
                    cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA)),
                    pPolicyCallbackData = IntPtr.Zero,
                    pSIPClientData = IntPtr.Zero,
                    dwUIChoice = WTD_UI_NONE,
                    fdwRevocationChecks = WTD_REVOKE_NONE,
                    dwUnionChoice = WTD_CHOICE_FILE,
                    pChoice = pFileInfo,
                    dwStateAction = WTD_STATEACTION_VERIFY,
                    hWVTStateData = IntPtr.Zero,
                    pwszURLReference = IntPtr.Zero,
                    dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
                    dwUIContext = 0,
                    pSignatureSettings = IntPtr.Zero
                };

                trustStatus = WinVerifyTrust(INVALID_HANDLE_VALUE, ref action, ref trustData);
                stateOpened = trustData.hWVTStateData != IntPtr.Zero;

                if (trustStatus != 0)
                {
                    return false;
                }

                return VerifyMicrosoftSignerFromStateData(trustData.hWVTStateData, out signerSubject);
            }
            catch
            {
                return false;
            }
            finally
            {
                if (stateOpened)
                {
                    trustData.dwStateAction = WTD_STATEACTION_CLOSE;
                    WinVerifyTrust(INVALID_HANDLE_VALUE, ref action, ref trustData);
                }
                if (pFileInfo != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(pFileInfo);
                }
                if (pFilePath != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(pFilePath);
                }
            }
        }

        private static bool VerifyCatalogSignature(string filePath, out string signerSubject)
        {
            signerSubject = null;

            try
            {
                using (FileStream fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    IntPtr hFile = fs.SafeFileHandle.DangerousGetHandle();
                    string[] hashAlgorithms = new[] { "SHA256", "SHA1" };

                    foreach (string hashAlg in hashAlgorithms)
                    {
                        if (VerifyCatalogSignatureWithAlgorithm(filePath, hFile, hashAlg, out signerSubject))
                        {
                            return true;
                        }
                    }
                }
            }
            catch
            {
            }

            return false;
        }

        private static bool VerifyCatalogSignatureWithAlgorithm(string filePath, IntPtr hFile, string hashAlgorithm, out string signerSubject)
        {
            signerSubject = null;
            IntPtr hCatAdmin = IntPtr.Zero;
            IntPtr hCatInfo = IntPtr.Zero;

            try
            {
                Guid subsystem = DRIVER_ACTION_VERIFY;
                if (!CryptCATAdminAcquireContext2(out hCatAdmin, ref subsystem, hashAlgorithm, IntPtr.Zero, 0) || hCatAdmin == IntPtr.Zero)
                {
                    return false;
                }

                uint hashSize = 0;
                CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, ref hashSize, null, 0);
                if (hashSize == 0)
                {
                    return false;
                }

                byte[] hashBytes = new byte[hashSize];
                if (!CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, ref hashSize, hashBytes, 0))
                {
                    return false;
                }

                string memberTag = BytesToUpperHex(hashBytes, (int)hashSize);
                IntPtr hPrevCatInfo = IntPtr.Zero;

                while (true)
                {
                    hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hashBytes, hashSize, 0, ref hPrevCatInfo);
                    if (hCatInfo == IntPtr.Zero)
                    {
                        // Enumeration finished; previous context was released by CryptCATAdminEnumCatalogFromHash
                        hPrevCatInfo = IntPtr.Zero;
                        break;
                    }

                    // Track hCatInfo in hPrevCatInfo so next iteration or finally releases it properly
                    hPrevCatInfo = hCatInfo;

                    CATALOG_INFO catInfo = new CATALOG_INFO
                    {
                        cbStruct = (uint)Marshal.SizeOf(typeof(CATALOG_INFO))
                    };

                    if (!CryptCATCatalogInfoFromContext(hCatInfo, ref catInfo, 0) || string.IsNullOrEmpty(catInfo.wszCatalogFile))
                    {
                        continue;
                    }

                    if (VerifySingleCatalogEntry(catInfo.wszCatalogFile, memberTag, filePath, hFile, hashBytes, hashSize, hCatAdmin, out signerSubject))
                    {
                        return true;
                    }
                }
            }
            catch
            {
                return false;
            }
            finally
            {
                if (hCatInfo != IntPtr.Zero && hCatAdmin != IntPtr.Zero)
                {
                    CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
                }
                if (hCatAdmin != IntPtr.Zero)
                {
                    CryptCATAdminReleaseContext(hCatAdmin, 0);
                }
            }

            return false;
        }

        private static bool VerifySingleCatalogEntry(
            string catalogFilePath,
            string memberTag,
            string memberFilePath,
            IntPtr hMemberFile,
            byte[] hashBytes,
            uint hashSize,
            IntPtr hCatAdmin,
            out string signerSubject)
        {
            signerSubject = null;

            IntPtr pCatalogFilePath = IntPtr.Zero;
            IntPtr pMemberTag = IntPtr.Zero;
            IntPtr pMemberFilePath = IntPtr.Zero;
            IntPtr pHashBytes = IntPtr.Zero;
            IntPtr pCatalogInfo = IntPtr.Zero;
            WINTRUST_DATA trustData = new WINTRUST_DATA();
            Guid action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            bool stateOpened = false;

            try
            {
                pCatalogFilePath = Marshal.StringToHGlobalUni(catalogFilePath);
                pMemberTag = Marshal.StringToHGlobalUni(memberTag);
                pMemberFilePath = Marshal.StringToHGlobalUni(memberFilePath);
                pHashBytes = Marshal.AllocHGlobal((int)hashSize);
                Marshal.Copy(hashBytes, 0, pHashBytes, (int)hashSize);

                WINTRUST_CATALOG_INFO catalogInfo = new WINTRUST_CATALOG_INFO
                {
                    cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_CATALOG_INFO)),
                    dwCatalogVersion = 0,
                    pcwszCatalogFilePath = pCatalogFilePath,
                    pcwszMemberTag = pMemberTag,
                    pcwszMemberFilePath = pMemberFilePath,
                    hMemberFile = hMemberFile,
                    pbCalculatedFileHash = pHashBytes,
                    cbCalculatedFileHash = hashSize,
                    pcCatalogContext = IntPtr.Zero,
                    hCatAdmin = hCatAdmin
                };

                pCatalogInfo = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_CATALOG_INFO)));
                Marshal.StructureToPtr(catalogInfo, pCatalogInfo, false);

                trustData = new WINTRUST_DATA
                {
                    cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA)),
                    pPolicyCallbackData = IntPtr.Zero,
                    pSIPClientData = IntPtr.Zero,
                    dwUIChoice = WTD_UI_NONE,
                    fdwRevocationChecks = WTD_REVOKE_NONE,
                    dwUnionChoice = WTD_CHOICE_CATALOG,
                    pChoice = pCatalogInfo,
                    dwStateAction = WTD_STATEACTION_VERIFY,
                    hWVTStateData = IntPtr.Zero,
                    pwszURLReference = IntPtr.Zero,
                    dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
                    dwUIContext = 0,
                    pSignatureSettings = IntPtr.Zero
                };

                uint status = WinVerifyTrust(INVALID_HANDLE_VALUE, ref action, ref trustData);
                stateOpened = trustData.hWVTStateData != IntPtr.Zero;

                if (status != 0)
                {
                    return false;
                }

                return VerifyMicrosoftSignerFromStateData(trustData.hWVTStateData, out signerSubject);
            }
            catch
            {
                return false;
            }
            finally
            {
                if (stateOpened)
                {
                    trustData.dwStateAction = WTD_STATEACTION_CLOSE;
                    WinVerifyTrust(INVALID_HANDLE_VALUE, ref action, ref trustData);
                }
                if (pCatalogInfo != IntPtr.Zero) Marshal.FreeHGlobal(pCatalogInfo);
                if (pHashBytes != IntPtr.Zero) Marshal.FreeHGlobal(pHashBytes);
                if (pMemberFilePath != IntPtr.Zero) Marshal.FreeHGlobal(pMemberFilePath);
                if (pMemberTag != IntPtr.Zero) Marshal.FreeHGlobal(pMemberTag);
                if (pCatalogFilePath != IntPtr.Zero) Marshal.FreeHGlobal(pCatalogFilePath);
            }
        }

        private static bool VerifyMicrosoftSignerFromStateData(IntPtr hWVTStateData, out string signerSubject)
        {
            signerSubject = null;
            if (hWVTStateData == IntPtr.Zero)
            {
                return false;
            }

            IntPtr pProvData = WTHelperProvDataFromStateData(hWVTStateData);
            if (pProvData == IntPtr.Zero)
            {
                return false;
            }

            IntPtr pProvSigner = WTHelperGetProvSignerFromChain(pProvData, 0, false, 0);
            if (pProvSigner == IntPtr.Zero)
            {
                return false;
            }

            List<X509Certificate2> chainCerts = new List<X509Certificate2>();
            try
            {
                for (uint i = 0; i < 32; i++)
                {
                    IntPtr pProvCert = WTHelperGetProvCertFromChain(pProvSigner, i);
                    if (pProvCert == IntPtr.Zero)
                    {
                        break;
                    }

                    CRYPT_PROVIDER_CERT_HEADER certHeader =
                        (CRYPT_PROVIDER_CERT_HEADER)Marshal.PtrToStructure(pProvCert, typeof(CRYPT_PROVIDER_CERT_HEADER));

                    if (certHeader.pCert != IntPtr.Zero)
                    {
                        chainCerts.Add(new X509Certificate2(certHeader.pCert));
                    }
                }

                return IsMicrosoftCertificateChain(chainCerts, out signerSubject);
            }
            finally
            {
                foreach (X509Certificate2 cert in chainCerts)
                {
                    try
                    {
                        cert.Dispose();
                    }
                    catch
                    {
                    }
                }
            }
        }

        internal static bool IsMicrosoftCertificateChain(IList<X509Certificate2> chainCerts, out string signerSubject)
        {
            signerSubject = null;
            if (chainCerts == null || chainCerts.Count < 2)
            {
                return false;
            }

            X509Certificate2 leaf = chainCerts[0];
            X509Certificate2 root = chainCerts[chainCerts.Count - 1];
            signerSubject = leaf.Subject;

            if (!IsMicrosoftLeafSubject(leaf))
            {
                return false;
            }

            return IsMicrosoftRootCertificate(root);
        }

        private static bool IsMicrosoftLeafSubject(X509Certificate2 cert)
        {
            List<KeyValuePair<string, string>> rdns = ParseDistinguishedName(cert.SubjectName);
            bool hasOrg = false;
            foreach (KeyValuePair<string, string> rdn in rdns)
            {
                if (string.Equals(rdn.Key, "O", StringComparison.OrdinalIgnoreCase))
                {
                    hasOrg = true;
                    if (string.Equals(rdn.Value, "Microsoft Corporation", StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
            }

            // Fallback only when O= is absent on the leaf subject
            if (!hasOrg)
            {
                foreach (KeyValuePair<string, string> rdn in rdns)
                {
                    if (string.Equals(rdn.Key, "CN", StringComparison.OrdinalIgnoreCase) &&
                        (string.Equals(rdn.Value, "Microsoft Corporation", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(rdn.Value, "Microsoft Windows", StringComparison.OrdinalIgnoreCase)))
                    {
                        return true;
                    }
                }
            }

            return false;
        }

        private static bool IsMicrosoftRootCertificate(X509Certificate2 rootCert)
        {
            List<KeyValuePair<string, string>> rdns = ParseDistinguishedName(rootCert.SubjectName);
            foreach (KeyValuePair<string, string> rdn in rdns)
            {
                if (string.Equals(rdn.Key, "O", StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(rdn.Value, "Microsoft Corporation", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
                if (string.Equals(rdn.Key, "OU", StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(rdn.Value, "Microsoft Corporation", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
                if (string.Equals(rdn.Key, "CN", StringComparison.OrdinalIgnoreCase) &&
                    rdn.Value.StartsWith("Microsoft ", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }

        private static List<KeyValuePair<string, string>> ParseDistinguishedName(X500DistinguishedName dn)
        {
            List<KeyValuePair<string, string>> result = new List<KeyValuePair<string, string>>();
            if (dn == null)
            {
                return result;
            }

            // Format(true) uses Windows CertNameToStrW with CERT_NAME_STR_CRLF_FLAG, placing each RDN on its own line.
            string formatted = dn.Format(true) ?? "";
            string[] lines = formatted.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (string rawLine in lines)
            {
                string line = rawLine.Trim();
                int eqIdx = line.IndexOf('=');
                if (eqIdx > 0 && eqIdx < line.Length - 1)
                {
                    string key = line.Substring(0, eqIdx).Trim();
                    string value = line.Substring(eqIdx + 1).Trim();
                    if (value.Length >= 2 && value.StartsWith("\"", StringComparison.Ordinal) && value.EndsWith("\"", StringComparison.Ordinal))
                    {
                        value = value.Substring(1, value.Length - 2).Replace("\"\"", "\"");
                    }
                    result.Add(new KeyValuePair<string, string>(key, value));
                }
            }

            return result;
        }

        private static string BytesToUpperHex(byte[] bytes, int length)
        {
            StringBuilder sb = new StringBuilder(length * 2);
            for (int i = 0; i < length; i++)
            {
                sb.Append(bytes[i].ToString("X2"));
            }
            return sb.ToString();
        }
    }
}
