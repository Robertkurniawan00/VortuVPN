using System.Text.Json;
using VortuVPN.Core.Models;

namespace VortuVPN.Core.Services;

public sealed class AppSettings
{
    public bool KillSwitchEnabled { get; set; } = true;
    public bool AutoReconnectEnabled { get; set; } = true;
    public bool MinimizeToTrayOnClose { get; set; } = true;
    public bool StartWithWindows { get; set; }
    public bool AutoConnectOnLaunch { get; set; }
    public string ThemeMode { get; set; } = "Dark"; // Dark | Light
    public string Language { get; set; } = "en";    // en | id
    public string DefaultDnsPreset { get; set; } = "Cloudflare 1.1.1.1 (Fastest)";
    public int DefaultMtu { get; set; } = 1380;
    public string? LastSelectedProfileId { get; set; }
    public List<SpeedTestResult> SpeedTestHistory { get; set; } = [];
}

public sealed class SettingsStore
{
    private readonly string _path;
    private readonly object _ioLock = new();

    public string? LastLoadError { get; private set; }

    public SettingsStore(string? customDirectory = null)
    {
        string dir = customDirectory ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "VortuVPN");
        Directory.CreateDirectory(dir);
        _path = Path.Combine(dir, "settings.json");
    }

    public AppSettings Load()
    {
        LastLoadError = null;
        if (!File.Exists(_path)) return new AppSettings();
        try
        {
            string json = File.ReadAllText(_path);
            return JsonSerializer.Deserialize<AppSettings>(json) ?? new AppSettings();
        }
        catch (Exception ex)
        {
            LastLoadError = ex.Message;
            return new AppSettings();
        }
    }

    public void Save(AppSettings settings)
    {
        if (settings.SpeedTestHistory.Count > 20)
        {
            settings.SpeedTestHistory = settings.SpeedTestHistory.Take(20).ToList();
        }
        string json = JsonSerializer.Serialize(settings, new JsonSerializerOptions { WriteIndented = true });
        lock (_ioLock)
        {
            string tmpPath = _path + ".tmp";
            File.WriteAllText(tmpPath, json);
            File.Move(tmpPath, _path, overwrite: true);
        }
    }
}
