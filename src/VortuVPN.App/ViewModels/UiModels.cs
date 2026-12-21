using VortuVPN.Core.Models;

namespace VortuVPN.App.ViewModels;

public sealed class AppGuardRuleItem
{
    public string Path { get; init; } = string.Empty;
    public string FileName => System.IO.Path.GetFileName(Path);
    public bool VpnOnly { get; init; }
    public string ModeBadge => VpnOnly ? "VPN-ONLY" : "BLOCK ALL";
}

public sealed class SpeedHistoryRow
{
    public string Label { get; init; } = string.Empty;
    public string DownText { get; init; } = string.Empty;
    public string UpText { get; init; } = string.Empty;
    public string PingText { get; init; } = string.Empty;
    public string EgressText { get; init; } = string.Empty;
    public string TimeText { get; init; } = string.Empty;

    public static SpeedHistoryRow FromResult(SpeedTestResult r) => new()
    {
        Label = r.Colo,
        DownText = $"↓ {r.DownloadMbps:0.0} Mbps",
        UpText = $"↑ {r.UploadMbps:0.0} Mbps",
        PingText = $"{r.PingMs:0.0} ms (±{r.JitterMs:0.0})",
        EgressText = r.EgressIp,
        TimeText = r.TimestampUtc.ToLocalTime().ToString("MM/dd HH:mm")
    };
}
