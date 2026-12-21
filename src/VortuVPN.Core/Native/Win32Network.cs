using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace VortuVPN.Core.Native;

public static class Win32Network
{
    public readonly record struct InterfaceCounters(ulong RxBytes, ulong TxBytes);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct MIB_IF_ROW2
    {
        public ulong InterfaceLuid;
        public uint InterfaceIndex;
        public Guid InterfaceGuid;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 257)]
        public string Alias;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 257)]
        public string Description;
        public uint PhysicalAddressLength;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
        public byte[] PhysicalAddress;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
        public byte[] PermanentPhysicalAddress;
        public uint Mtu;
        public uint Type;
        public uint TunnelType;
        public uint MediaType;
        public uint PhysicalMediumType;
        public uint AccessType;
        public uint DirectionType;
        public byte InterfaceAndOperStatusFlags;
        public uint OperStatus;
        public uint AdminStatus;
        public uint MediaConnectState;
        public Guid NetworkGuid;
        public uint ConnectionType;
        public ulong TransmitLinkSpeed;
        public ulong ReceiveLinkSpeed;
        public ulong InOctets;
        public ulong InUcastPkts;
        public ulong InNUcastPkts;
        public ulong InDiscards;
        public ulong InErrors;
        public ulong InUnknownProtos;
        public ulong InUcastOctets;
        public ulong InMulticastOctets;
        public ulong InBroadcastOctets;
        public ulong OutOctets;
        public ulong OutUcastPkts;
        public ulong OutNUcastPkts;
        public ulong OutDiscards;
        public ulong OutErrors;
        public ulong OutUcastOctets;
        public ulong OutMulticastOctets;
        public ulong OutBroadcastOctets;
        public ulong OutQLen;
    }

    [DllImport("iphlpapi.dll", CharSet = CharSet.Unicode)]
    private static extern int ConvertInterfaceAliasToLuid(string interfaceAlias, out ulong interfaceLuid);

    [DllImport("iphlpapi.dll")]
    private static extern int GetIfEntry2(ref MIB_IF_ROW2 row);

    public static bool IsRunningElevated()
    {
        using var id = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(id);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    public static bool TryGetInterfaceLuid(string adapterAlias, out ulong luid)
    {
        luid = 0;
        if (string.IsNullOrWhiteSpace(adapterAlias)) return false;
        return ConvertInterfaceAliasToLuid(adapterAlias, out luid) == 0 && luid != 0;
    }

    /// <summary>
    /// Reads real OS-level byte counters directly from Windows IP Helper API (GetIfEntry2)
    /// for the specified Wintun / network interface alias.
    /// </summary>
    public static bool TryGetInterfaceCounters(string adapterAlias, out InterfaceCounters counters)
    {
        counters = default;
        if (TryGetInterfaceLuid(adapterAlias, out ulong luid))
        {
            var row = new MIB_IF_ROW2 { InterfaceLuid = luid };
            if (GetIfEntry2(ref row) == 0)
            {
                counters = new InterfaceCounters(row.InOctets, row.OutOctets);
                return true;
            }
        }

        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (string.Equals(nic.Name, adapterAlias, StringComparison.OrdinalIgnoreCase))
            {
                var stats = nic.GetIPStatistics();
                counters = new InterfaceCounters(
                    (ulong)stats.BytesReceived,
                    (ulong)stats.BytesSent);
                return true;
            }
        }
        return false;
    }

    private const string KillSwitchRulePrefix = "VortuVPN_KillSwitch_";

    public static async Task DisableFirewallFallbackAsync(CancellationToken ct = default)
    {
        if (!IsRunningElevated()) return;
        // Clean up any legacy persistent netsh rules left by older versions (note: Windows Firewall evaluates
        // explicit outbound Block rules before Allow rules, so VortuVPN exclusively uses native kernel WFP sessions).
        string[] suffixes = ["AllowLoopback", "AllowLAN", "AllowTunnel", "AllowEndpoint", "BlockLeak"];
        foreach (var s in suffixes)
        {
            await RunNetshAsync($"advfirewall firewall delete rule name=\"{KillSwitchRulePrefix}{s}\"", ct).ConfigureAwait(false);
        }
    }

    public static async Task<string> GetActiveRoutingSummaryAsync(CancellationToken ct = default)
    {
        using var proc = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = "route",
                Arguments = "print -4",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            }
        };
        proc.Start();
        var outTask = proc.StandardOutput.ReadToEndAsync(ct);
        var errTask = proc.StandardError.ReadToEndAsync(ct);
        await Task.WhenAll(outTask, errTask, proc.WaitForExitAsync(ct)).ConfigureAwait(false);
        return outTask.Result;
    }

    private static async Task RunNetshAsync(string arguments, CancellationToken ct)
    {
        using var proc = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = "netsh",
                Arguments = arguments,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            }
        };
        proc.Start();
        var outTask = proc.StandardOutput.ReadToEndAsync(ct);
        var errTask = proc.StandardError.ReadToEndAsync(ct);
        await Task.WhenAll(outTask, errTask, proc.WaitForExitAsync(ct)).ConfigureAwait(false);
    }
}
