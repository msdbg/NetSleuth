using System.Runtime.InteropServices;
using Microsoft.Extensions.Logging;
using NetSleuth.Core.Interfaces;

namespace NetSleuth.Infrastructure.Win32;

public class NativePipeEnumerator : IPipeEnumerator
{
    private readonly ILogger<NativePipeEnumerator> _logger;
    private const string PipePath = @"\\.\pipe\*";

    public NativePipeEnumerator(ILogger<NativePipeEnumerator> logger)
    {
        _logger = logger;
    }

    public IEnumerable<PipeResult> ScanPipes()
    {
        var results = new List<PipeResult>();
        WIN32_FIND_DATA findData;

        IntPtr hFind = FindFirstFile(PipePath, out findData);

        if (hFind == new IntPtr(-1))
        {
            _logger.LogError("Failed to access pipe directory. Win32 Error: {Code}", Marshal.GetLastWin32Error());
            return results;
        }

        try
        {
            do
            {
                string pipeName = findData.cFileName;
                if (pipeName == "." || pipeName == "..") 
                    continue;

                if (IsSuspicious(pipeName, out string reason))
                {
                    
                    results.Add(new PipeResult(pipeName, true, reason ?? "Unknown"));
                }
                else
                {
                    results.Add(new PipeResult(pipeName, false, "Normal"));
                }

            } while (FindNextFile(hFind, out findData));
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Critical error during pipe enumeration");
        }
        finally
        {
            FindClose(hFind);
        }

        return results;
    }

    private static bool IsSuspicious(string name, out string reason)
    {
        reason = string.Empty;

        if (System.Text.RegularExpressions.Regex.IsMatch(name, @"^msagent_[0-9a-f]+$", System.Text.RegularExpressions.RegexOptions.IgnoreCase))
        {
            reason = "Cobalt Strike SMB Beacon (msagent)";
            return true;
        }

        if (System.Text.RegularExpressions.Regex.IsMatch(name, @"^postex_[0-9a-f]+$", System.Text.RegularExpressions.RegexOptions.IgnoreCase))
        {
            reason = "Cobalt Strike Post-Ex Job";
            return true;
        }

        if (System.Text.RegularExpressions.Regex.IsMatch(name, @"^[0-9a-f]{8,12}$", System.Text.RegularExpressions.RegexOptions.IgnoreCase))
        {
            reason = "High Entropy Hex String (Potential Custom C2)";
            return true;
        }

        return false;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
    private struct WIN32_FIND_DATA
    {
        public uint dwFileAttributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME ftCreationTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME ftLastAccessTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME ftLastWriteTime;
        public uint nFileSizeHigh;
        public uint nFileSizeLow;
        public uint dwReserved0;
        public uint dwReserved1;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string cFileName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)]
        public string cAlternateFileName;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Auto, SetLastError = true)]
    private static extern IntPtr FindFirstFile(string lpFileName, out WIN32_FIND_DATA lpFindFileData);

    [DllImport("kernel32.dll", CharSet = CharSet.Auto, SetLastError = true)]
    private static extern bool FindNextFile(IntPtr hFindFile, out WIN32_FIND_DATA lpFindFileData);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool FindClose(IntPtr hFindFile);
}