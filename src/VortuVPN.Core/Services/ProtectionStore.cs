using System.Text.Json;

namespace VortuVPN.Core.Services;

public sealed class SmartProtectionSettings
{
    public bool ThreatShieldEnabled { get; set; } = true;
    public bool AppGuardEnabled { get; set; } = true;
    public bool BlockAds { get; set; } = true;
    public bool BlockTrackers { get; set; } = true;
    public bool BlockTelemetry { get; set; } = true;
    public bool BlockMalware { get; set; } = true;
    public List<string> CustomBlockedDomains { get; set; } = [];
    public List<string> AllowlistDomains { get; set; } = [];
    public List<string> BlockedApps { get; set; } = [];
    public List<string> VpnOnlyApps { get; set; } = [];
}

public sealed class ProtectionStore
{
    private readonly string _path;
    private readonly object _ioLock = new();

    public string? LastLoadError { get; private set; }

    public ProtectionStore(string? customDirectory = null)
    {
        string dir = customDirectory ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "VortuVPN");
        Directory.CreateDirectory(dir);
        _path = Path.Combine(dir, "protection.json");
    }

    public SmartProtectionSettings Load()
    {
        LastLoadError = null;
        if (!File.Exists(_path)) return new SmartProtectionSettings();
        try
        {
            string json = File.ReadAllText(_path);
            return JsonSerializer.Deserialize<SmartProtectionSettings>(json) ?? new SmartProtectionSettings();
        }
        catch (Exception ex)
        {
            LastLoadError = ex.Message;
            return new SmartProtectionSettings();
        }
    }

    public void Save(SmartProtectionSettings settings)
    {
        string json = JsonSerializer.Serialize(settings, new JsonSerializerOptions { WriteIndented = true });
        lock (_ioLock)
        {
            string tmpPath = _path + ".tmp";
            File.WriteAllText(tmpPath, json);
            File.Move(tmpPath, _path, overwrite: true);
        }
    }
}
