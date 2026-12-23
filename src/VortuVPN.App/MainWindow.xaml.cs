using System.ComponentModel;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Forms;
using System.Windows.Input;
using System.Windows.Interop;
using VortuVPN.App.ViewModels;

namespace VortuVPN.App;

public partial class MainWindow : Window
{
    private const int DWMWA_USE_IMMERSIVE_DARK_MODE = 20;

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    private readonly MainViewModel _vm;
    private readonly NotifyIcon? _trayIcon;
    private Icon? _baseAppIcon;
    private Icon? _currentTrayIcon;
    private string _lastTrayState = string.Empty;
    private bool _exitingExplicitly;
    private bool _exitInProgress;
    private bool _allowWindowClose;

    public MainWindow() : this(enableTray: true) { }

    public MainWindow(bool enableTray)
    {
        InitializeComponent();
        _vm = new MainViewModel();
        DataContext = _vm;

        SourceInitialized += (_, _) => ApplyDarkTitleBar();
        PreviewKeyDown += MainWindow_PreviewKeyDown;

        if (enableTray)
        {
            try
            {
                _baseAppIcon = SystemIcons.Shield;
                try
                {
                    var uri = new Uri("pack://application:,,,/Resources/vortuvpn.ico", UriKind.Absolute);
                    var streamInfo = System.Windows.Application.GetResourceStream(uri);
                    if (streamInfo is not null)
                    {
                        _baseAppIcon = new Icon(streamInfo.Stream);
                    }
                }
                catch
                {
                    // Fallback to system shield
                }

                _currentTrayIcon = CreateBadgedTrayIcon(_baseAppIcon, Color.FromArgb(139, 152, 174));
                _trayIcon = new NotifyIcon
                {
                    Icon = _currentTrayIcon,
                    Visible = true,
                    Text = "VortuVPN · Disconnected"
                };

                var menu = new ContextMenuStrip();
                menu.Items.Add("Open VortuVPN", null, (_, _) => Dispatcher.Invoke(RestoreFromTray));
                var connectItem = new ToolStripMenuItem("Connect / Disconnect", null, (_, _) => Dispatcher.Invoke(() => _ = _vm.ToggleConnectAsync()));
                menu.Items.Add(connectItem);

                var quickServersMenu = new ToolStripMenuItem("Quick Servers (Favorites / Fastest)");
                menu.Items.Add(quickServersMenu);

                menu.Items.Add(new ToolStripSeparator());
                menu.Items.Add("Exit VortuVPN", null, (_, _) => Dispatcher.Invoke(() => _ = ExitApplicationAsync()));

                menu.Opening += (_, _) =>
                {
                    connectItem.Text = _vm.IsConnected
                        ? $"Disconnect ({_vm.SelectedProfile?.Name ?? "VPN"})"
                        : "Quick Connect";
                    quickServersMenu.DropDownItems.Clear();
                    var quickList = _vm.GetTrayQuickServers(6);
                    if (quickList.Count == 0)
                    {
                        quickServersMenu.DropDownItems.Add(new ToolStripMenuItem("(No saved servers)") { Enabled = false });
                    }
                    else
                    {
                        foreach (var srv in quickList)
                        {
                            string star = srv.IsFavorite ? "★ " : "";
                            string lat = srv.LastLatencyMs.HasValue ? $" ({srv.LastLatencyMs.Value:0} ms)" : "";
                            var item = new ToolStripMenuItem($"{star}{srv.Name}{lat}");
                            var captured = srv;
                            item.Click += (_, _) => Dispatcher.Invoke(() => _ = _vm.QuickConnectProfileAsync(captured));
                            quickServersMenu.DropDownItems.Add(item);
                        }
                    }
                };

                _trayIcon.ContextMenuStrip = menu;
                _trayIcon.DoubleClick += (_, _) => Dispatcher.Invoke(RestoreFromTray);
            }
            catch
            {
                _trayIcon = null;
            }
        }

        _vm.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName is nameof(MainViewModel.TunnelState) or nameof(MainViewModel.HeroSubText) or nameof(MainViewModel.RttText))
            {
                UpdateTrayVisuals();
            }
        };

        _vm.ResetPasswordBoxRequested += () =>
        {
            Dispatcher.BeginInvoke(() => ImportPasswordBox?.Clear());
        };

        _vm.StatusNotificationRequested += (title, msg) =>
        {
            if (_trayIcon is null) return;
            Dispatcher.BeginInvoke(() =>
            {
                try
                {
                    _trayIcon?.ShowBalloonTip(2500, title, msg, ToolTipIcon.Info);
                }
                catch
                {
                    // Ignore balloon notification errors on restricted shells
                }
            });
        };

        if (System.Windows.Application.Current is not null)
        {
            System.Windows.Application.Current.SessionEnding += (_, _) =>
            {
                _exitingExplicitly = true;
                _allowWindowClose = true;
                CleanupTray();
                try { Task.Run(() => _vm.DisposeAsync().AsTask()).Wait(2000); } catch { }
            };
        }
    }

    private void ApplyDarkTitleBar()
    {
        try
        {
            var hwnd = new WindowInteropHelper(this).Handle;
            if (hwnd == IntPtr.Zero) return;
            int useDark = 1;
            _ = DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, ref useDark, sizeof(int));
        }
        catch
        {
            // Ignore on older Windows builds
        }
    }

    private void MainWindow_PreviewKeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (Keyboard.Modifiers == ModifierKeys.Control && e.Key == Key.Enter)
        {
            if (_vm.ConnectToggleCommand.CanExecute(null))
            {
                _vm.ConnectToggleCommand.Execute(null);
                e.Handled = true;
            }
        }
        else if (Keyboard.Modifiers == ModifierKeys.Control && e.Key == Key.F)
        {
            if (TabHome.Visibility == Visibility.Visible)
            {
                ServerSearchBox?.Focus();
                ServerSearchBox?.SelectAll();
                e.Handled = true;
            }
        }
    }

    private static Icon CreateBadgedTrayIcon(Icon baseIcon, Color dotColor)
    {
        using var bmp = new Bitmap(32, 32);
        using (var g = Graphics.FromImage(bmp))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Color.Transparent);
            g.DrawIcon(baseIcon, new Rectangle(0, 0, 32, 32));
            using var outline = new SolidBrush(Color.FromArgb(13, 17, 23));
            g.FillEllipse(outline, 19, 19, 13, 13);
            using var fill = new SolidBrush(dotColor);
            g.FillEllipse(fill, 21, 21, 9, 9);
        }
        IntPtr hIcon = bmp.GetHicon();
        try
        {
            using var tmp = System.Drawing.Icon.FromHandle(hIcon);
            return (Icon)tmp.Clone();
        }
        finally
        {
            DestroyIcon(hIcon);
        }
    }

    private void UpdateTrayVisuals()
    {
        if (_trayIcon is null || _baseAppIcon is null) return;
        Dispatcher.BeginInvoke(() =>
        {
            try
            {
                string state = _vm.TunnelState;
                if (!string.Equals(_lastTrayState, state, StringComparison.OrdinalIgnoreCase))
                {
                    _lastTrayState = state;
                    Color dot = state switch
                    {
                        "Connected" => Color.FromArgb(16, 185, 129),
                        "Connecting" => Color.FromArgb(245, 158, 11),
                        "Error" => Color.FromArgb(244, 63, 94),
                        _ => Color.FromArgb(139, 152, 174)
                    };
                    var oldIcon = _currentTrayIcon;
                    _currentTrayIcon = CreateBadgedTrayIcon(_baseAppIcon, dot);
                    _trayIcon.Icon = _currentTrayIcon;
                    oldIcon?.Dispose();
                }

                string tip = _vm.IsConnected
                    ? $"VortuVPN · {_vm.SelectedProfile?.Name ?? "Connected"} ({_vm.RttText})"
                    : $"VortuVPN · {state}";
                _trayIcon.Text = tip.Length > 63 ? tip[..63] : tip;
            }
            catch
            {
                // Ignore tray update errors
            }
        });
    }

    private void Nav_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.RadioButton rb || rb.Tag is not string tag) return;
        SelectTab(tag);
    }

    public void SelectTab(string tag)
    {
        string normalized = (tag ?? "Home").Trim();
        TabHome.Visibility = normalized.Equals("Home", StringComparison.OrdinalIgnoreCase) ? Visibility.Visible : Visibility.Collapsed;
        TabServers.Visibility = normalized.Equals("Servers", StringComparison.OrdinalIgnoreCase) ? Visibility.Visible : Visibility.Collapsed;
        TabProtection.Visibility = normalized.Equals("Protection", StringComparison.OrdinalIgnoreCase) ? Visibility.Visible : Visibility.Collapsed;
        TabSpeed.Visibility = normalized.Equals("Speed", StringComparison.OrdinalIgnoreCase) ? Visibility.Visible : Visibility.Collapsed;
        TabSettings.Visibility = normalized.Equals("Settings", StringComparison.OrdinalIgnoreCase) ? Visibility.Visible : Visibility.Collapsed;

        NavHome.IsChecked = TabHome.Visibility == Visibility.Visible;
        NavServers.IsChecked = TabServers.Visibility == Visibility.Visible;
        NavProtection.IsChecked = TabProtection.Visibility == Visibility.Visible;
        NavSpeed.IsChecked = TabSpeed.Visibility == Visibility.Visible;
        NavSettings.IsChecked = TabSettings.Visibility == Visibility.Visible;
    }

    private void LocationList_DoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (_vm.SelectedProfile is null) return;
        if (!_vm.IsConnected && !_vm.IsConnecting && _vm.ConnectToggleCommand.CanExecute(null))
        {
            _vm.ConnectToggleCommand.Execute(null);
        }
    }

    private void ImportPasswordBox_PasswordChanged(object sender, RoutedEventArgs e)
    {
        if (sender is System.Windows.Controls.PasswordBox pb)
        {
            _vm.ImportOvpnPassword = pb.Password;
        }
    }

    internal void RestoreFromTray()
    {
        Show();
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        Activate();
        Topmost = true;
        Topmost = false;
        Focus();
    }

    private void CleanupTray()
    {
        try
        {
            if (_trayIcon is not null)
            {
                _trayIcon.Visible = false;
                _trayIcon.Dispose();
            }
            _currentTrayIcon?.Dispose();
            _currentTrayIcon = null;
            _baseAppIcon?.Dispose();
            _baseAppIcon = null;
        }
        catch
        {
            // Ignore tray cleanup errors
        }
    }

    private async Task ExitApplicationAsync()
    {
        if (_exitInProgress) return;
        _exitInProgress = true;
        _exitingExplicitly = true;
        CleanupTray();
        try
        {
            await _vm.DisposeAsync();
        }
        catch
        {
            // Ignore disposal exceptions on shutdown
        }
        finally
        {
            _allowWindowClose = true;
            _exitInProgress = false;
            System.Windows.Application.Current?.Shutdown();
        }
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (_allowWindowClose)
        {
            base.OnClosing(e);
            return;
        }
        if (_exitInProgress)
        {
            e.Cancel = true;
            return;
        }
        if (!_exitingExplicitly && (_vm.IsConnected || _vm.IsConnecting || _vm.MinimizeToTrayOnClose))
        {
            e.Cancel = true;
            Hide();
            try
            {
                string msg = (_vm.IsConnected || _vm.IsConnecting)
                    ? "Tunnel active in background tray. Right-click tray icon to exit."
                    : "VortuVPN minimized to system tray. Right-click tray icon to exit.";
                _trayIcon?.ShowBalloonTip(1800, "VortuVPN", msg, ToolTipIcon.None);
            }
            catch
            {
                // Ignore
            }
            return;
        }
        if (!_exitingExplicitly)
        {
            e.Cancel = true;
            _ = ExitApplicationAsync();
            return;
        }
        base.OnClosing(e);
    }
}
