using System.Diagnostics;

namespace VortuVPN.Core.Services;

public sealed record RunningAppItem(string DisplayName, string FileName, string FullPath)
{
    public string Label => $"{DisplayName} ({FileName})";
    public override string ToString() => Label;
}

/// <summary>
/// Discovers active user-accessible Windows executables for one-click App Guard rules,
/// filtering out VortuVPN binaries and critical OS shell/kernel host processes.
/// </summary>
public static class RunningAppsProvider
{
    private static readonly HashSet<string> ExcludedFileNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "vortuvpn.exe",
        "vortuvpn-core.exe",
        "openvpn.exe",
        "system",
        "idle",
        "registry",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "winlogon.exe",
        "services.exe",
        "lsass.exe",
        "svchost.exe",
        "dwm.exe",
        "explorer.exe",
        "sihost.exe",
        "taskhostw.exe",
        "fontdrvhost.exe",
        "runtimebroker.exe",
        "searchhost.exe",
        "startmenuexperiencehost.exe",
        "shellexperiencehost.exe",
        "applicationframehost.exe",
        "conhost.exe",
        "dllhost.exe",
        "audiodg.exe",
        "spoolsv.exe",
        "ctfmon.exe",
        "lockapp.exe",
        "textinputhost.exe",
        "widgetservice.exe",
        "widgets.exe",
        "securityhealthservice.exe",
        "msmpeng.exe",
        "smartscreen.exe"
    };

    public static bool IsExcluded(string fileName)
        => string.IsNullOrWhiteSpace(fileName) || ExcludedFileNames.Contains(fileName);

    public static List<RunningAppItem> GetRunningApps()
    {
        var seen = new Dictionary<string, RunningAppItem>(StringComparer.OrdinalIgnoreCase);
        Process[] procs;
        try
        {
            procs = Process.GetProcesses();
        }
        catch
        {
            return [];
        }

        foreach (var proc in procs)
        {
            try
            {
                string? path = proc.MainModule?.FileName;
                if (string.IsNullOrWhiteSpace(path) || !path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                    continue;

                string fileName = Path.GetFileName(path);
                if (IsExcluded(fileName))
                    continue;

                if (!seen.ContainsKey(path))
                {
                    string display = proc.ProcessName;
                    try
                    {
                        var fvi = FileVersionInfo.GetVersionInfo(path);
                        if (!string.IsNullOrWhiteSpace(fvi.FileDescription))
                            display = fvi.FileDescription.Trim();
                    }
                    catch
                    {
                        // Ignore version info errors
                    }
                    seen[path] = new RunningAppItem(display, fileName, path);
                }
            }
            catch
            {
                // Access denied or exited process — skip safely
            }
            finally
            {
                proc.Dispose();
            }
        }

        return seen.Values
            .OrderBy(a => a.DisplayName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(a => a.FileName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }
}
