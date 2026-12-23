# VortuVPN

<p align="center">
  <img src="assets/vortuvpn_logo.png" alt="VortuVPN Logo" width="128" />
</p>

<p align="center">
  <strong>v1.3.0</strong> · Open-source Layer-3 VPN client, kernel WFP leak protection, DNS Threat &amp; Ad Shield, browser companion extension, and self-hosted WireGuard server for Windows &amp; Linux.
</p>

---

## What's New in v1.3.0
- **New Geometric V-Shield Brand & Electric-Blue Theme**: Redesigned transparent interlocking V-shield logo (`assets/vortuvpn_logo.png`, rounded navy badge `vortuvpn-shortcut.ico`, multi-size `.ico`, and extension icons) paired with a cohesive Electric Blue (`#3B9BFF` / `#60A5FA`) + Deep Navy theme across both the WPF desktop client and Chrome extension.
- **Persistent Extension Pairing Token**: `vortuvpn-core` now persists its CSPRNG `bridge.token` (`0600`) across service restarts/reboots so you no longer need to re-pair the Chrome extension every time Windows restarts (rotation still supported).
- **Upgraded DNS Threat Shield Engine**: Real RFC 1035 minimum-answer TTL parsing (clamped 15s–5m), **hedged parallel upstream failover** (300 ms hedge eliminates multi-second stalls on blocked resolvers), atomic DNS cache telemetry (`Queries / Hits / Misses`), `Flush Cache` and `Reset Hits` IPC actions, and context-aware bypass domain resolution (3s per-domain timeout).
- **Major Desktop UX Upgrades**:
  - **Single-instance tray wake** via `Local\VortuVPNShowWindow` event handle (re-launching the shortcut smoothly restores the running window instead of showing a popup dialog).
  - **Running Apps Picker** in `Protection` tab for one-click `Block` / `VPN-Only` WFP rules on active user processes.
  - **Network Self-Test** card in `Speed Test` tab (DNS resolution + TCP 1.1.1.1/8.8.8.8 + WFP/Shield/Cache health check).
  - **Dynamic System Tray Quick Servers** submenu (Favorites & lowest-latency servers).
  - **Signal Quality Indicators** on every server row (Excellent / Good / Fair / Poor color dots) & wired global Default DNS / MTU preferences.
  - Cleared `PasswordBox` automatically after importing `.ovpn` profiles.
- **Chrome Extension Security & Performance Fixes**:
  - Replaced plaintext `http://ip-api.com` GeoIP fallback with **`https://ipwho.is`**.
  - Fixed Desktop Shield-Proxy-Only popup state to show an accurate amber **`SHD`** badge and amber power button when the L3 VPN tunnel is off.
  - Deduplicated `syncAllWithCore` updates so 1.5s popup polling stops spamming `chrome.proxy.settings` / `webRTCIPHandlingPolicy` / `declarativeNetRequest` APIs when nothing changed.

---

## Key Features

### Core VPN & Security
- **Dual Protocol Layer-3 Tunneling**: Native WireGuard (`Noise_IKpsk2`) via Wintun and bundled portable OpenVPN 2.6.14 (with strict directive **allowlist** sanitization and ephemeral password-protected management socket).
- **Fail-Closed Kernel WFP Kill-Switch**: Dynamic Windows Filtering Platform (`VortuVPN.Wfp.dll`) sessions covering both inbound & outbound IPv4/IPv6 layers, protocol- and endpoint-specific permits, LAN DNS (port 53) leak blocking, and automatic cleanup on disconnect or crash. If WFP fails to arm while Kill-Switch is enabled, the tunnel fails closed instead of reporting connected.
- **Per-App Kernel WFP Guard**: Lock specific `.exe` files to **VPN-Only** (including offline loopback port `10808` proxy blocking) or **Block All** network traffic, with long-path support (up to 4,096 chars) and cached kernel filter counts.
- **Hardened Background Service (`VortuVPNCore`)**: Windows service running with quoted binary path, automatic SCM crash recovery (2s/5s/10s restart), and least-privilege Named Pipe IPC (`\\.\pipe\VortuVPNCore` with `GRGW` ACL for non-admin UI clients).
- **Encrypted Credential Storage**: DPAPI-encrypted profile vault (`profiles.dat`) with cross-process mutex locking, `ZeroMemory` hygiene, and corruption backup reporting; separate persisted global preferences (`settings.json`) and protection rules (`protection.json`).
- **DNS Threat & Ad Shield + Local Proxy**:
  - Embedded RFC 1035 loopback **UDP + TCP** DNS filter (`127.0.0.53:53`) with TTL-aware caching, ~110 built-in domains, **category toggles** (Ads, Trackers, Telemetry, Malware), custom blocklist, **allowlist/whitelist**, and ring-buffer hit history.
  - High-speed single-port SOCKS5 / HTTP CONNECT local proxy (`127.0.0.1:10808`) with 256 KB loopback buffers, 5-minute idle timeout, single-lookup DNS rebinding protection, and RFC 9110 hop-by-hop header stripping.
- **Authenticated Extension Bridge**: Localhost control bridge (`127.0.0.1:10809`) secured by a CSPRNG **pairing token** (`X-VortuVPN-Token`, constant-time validation) with one-click copy and rotation in Settings.
- **SSRF-Safe Discovery & Diagnostics**: HTTPS-only subscription imports, DNS- and redirect-validated remote fetches with streaming size caps, HTTPS GeoIP fallback (`ipwho.is`), IPv6 WireGuard config preservation, time-boxed speed tests (8s down / 6s up) with live Mbps progress, and streaming reachability audits.

### Desktop Client (`VortuVPN.App` · .NET 8 WPF)
- **Modern Dark Obsidian UI**: DWM immersive dark title bar, icon sidebar (`Home`, `Servers`, `Protection`, `Speed Test`, `Settings`), keyboard focus rings, and shortcuts (`Ctrl+Enter` connect/disconnect, `Ctrl+F` search servers).
- **Home Dashboard**: Animated connecting pulse ring, tabular uptime counter, **live 40s Rx/Tx traffic waveform sparkline**, actionable error banner (`Retry` / `Copy Error`), server search, protocol filter chips (`All` / `WG` / `OVPN` / `★ Fav`), favorites, and double-click connect.
- **Servers & Profile Editor**: Full edit support (name, endpoint, DNS/MTU presets, split-tunnel bypass, obfs key), masked `PasswordBox` input, export confirmation warning for plaintext keys/passwords, and deletion of inactive profiles while connected.
- **Dedicated Protection Tab**: Interactive per-app WFP Guard list (toggle `BLOCK ALL` / `VPN-ONLY` or remove individual apps), Threat Shield category toggles + custom blocklist + allowlist, and Windows Smart App Control / Authenticode binary audit.
- **Speed Test & Diagnostics**: Live progress bar, recent speed history (Direct vs VPN comparison), DNS resolver inspection, and routing table view.
- **Dynamic System Tray & Settings**: Status-badged tray icon (Connected / Connecting / Disconnected / Error), dynamic tooltip, persisted *Minimize to Tray*, *Start with Windows*, *Auto-Connect*, *Kill-Switch*, and *Auto-Reconnect Watchdog* (including `Error` and stale WireGuard handshake recovery), plus a filterable/exportable Engine Activity Log.

### Companion Browser Extension (Chrome MV3)
- **2-Mode Operation**: **Desktop VPN** (synced with Desktop L3 tunnel & paired via token) and **Extension-Only** (standalone proxy mode with explicit public-proxy privacy notice).
- **Accurate Status Badges**: Shows **`ON`** (emerald) for active VPN/proxy tunneling and **`SHD`** (amber) when only the local Threat Shield proxy is active without an L3 tunnel.
- **Expanded Protection**: WebRTC leak prevention, **65 Declarative Net Request tracker/ad/cryptominer rules**, per-site bypass, and `chrome.storage.session`-backed caches that survive MV3 service worker restarts.

### Self-Hosted WireGuard Server (`vortuvpn-server`)
- Cross-platform Go WireGuard server (Linux & Windows) with atomic config saves, per-peer `/stats` telemetry, automatic `INPUT` UDP firewall rule, and `TCPMSS --clamp-mss-to-pmtu` clamping on Linux.

---

## Architecture Overview

```text
+-------------------------------------------------------------------+
|                        VortuVPN.App (WPF)                         |
|   .NET 8 Non-Admin Desktop UI, Dark Title Bar, Tray & Waveforms   |
+--------------------------------+----------------------------------+
                                 | Named Pipe IPC (GRGW ACL)
+--------------------------------v----------------------------------+
|                      vortuvpn-core (Go)                           |
|  Service, WG/OVPN Engine, UDP+TCP DNS Shield, Proxy, Token Bridge |
+---------------+----------------------------------+----------------+
                |                                  |
+---------------v---------------+  +---------------v----------------+
|     VortuVPN.Wfp.dll (C)      |  |    Wintun / OpenVPN Tunnel     |
|  Fail-Closed WFP & App Guard  |  |     Layer-3 Virtual Adapter    |
+-------------------------------+  +--------------------------------+
                ^
                | HTTP 127.0.0.1:10809 (X-VortuVPN-Token)
+---------------+---------------+
|   Chromium Extension (MV3)    |
|  PAC, WebRTC & 65 DNR Rules   |
+-------------------------------+
```

| Component | Language / Stack | Role |
| :--- | :--- | :--- |
| **`src/VortuVPN.App`** | C# (.NET 8 WPF) | Desktop client (`Home`, `Servers`, `Protection`, `Speed Test`, `Settings`) and dynamic system tray. |
| **`src/VortuVPN.Core`** | C# (.NET 8) | DPAPI vault, settings/protection stores, IPC client, diagnostics, discovery, and config parsers. |
| **`src/VortuVPN.Core.Tests`** | C# (.NET 8) | Automated verification suite (12 core tests). |
| **`engine/cmd/vortuvpn-core`** | Go 1.23 | Privileged background service, tunnel orchestrator, DNS/HTTP/SOCKS5 engines, and token-secured bridge. |
| **`engine/cmd/vortuvpn-server`** | Go 1.23 | Standalone WireGuard server with peer management and per-peer `/stats`. |
| **`native/VortuVPN.Wfp`** | C (Win32 WFP) | Dynamic kernel WFP sublayer for fail-closed kill-switch, LAN DNS blocking, and per-app locks. |
| **`extension/`** | JavaScript (MV3) | Browser companion with pairing token auth, WebRTC protection, and 65 DNR rules. |
| **`deploy/`** | Shell / Docker / Inno | Hardened systemd installer, Docker image, and Inno Setup installer (`1.3.0`). |
| **`.github/workflows/ci.yml`** | GitHub Actions | Automated CI for Go tests/builds, Zig WFP DLL, .NET 8 build/tests, and extension checks. |

---

## Building from Source

### Prerequisites
- Windows 10/11 (64-bit)
- [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0)
- [Go 1.23+](https://go.dev/)
- [Zig 0.13+](https://ziglang.org/) (cross-compiles `VortuVPN.Wfp.dll`)
- PowerShell 5.1 or 7+

### Build Steps
`build.ps1` compiles into a clean staging folder (`dist\.staging\VortuVPN`), verifies **SHA-256 checksums** for `wintun.dll` and `openvpn.exe`, runs **Go & C# unit tests**, packages portable ZIP archives, and safely handles a running `VortuVPNCore` service:

```powershell
# Standard build + tests + ZIP archives
powershell -ExecutionPolicy Bypass -File .\build.ps1

# Fast build without running tests
powershell -ExecutionPolicy Bypass -File .\build.ps1 -SkipTests

# Stop/swap/restart VortuVPNCore automatically (when run as Administrator)
powershell -ExecutionPolicy Bypass -File .\build.ps1 -RestartService

# Sign binaries with an Authenticode certificate
powershell -ExecutionPolicy Bypass -File .\build.ps1 -CertPfxPath .\cert.pfx -CertPassword "YOUR_PASSWORD"
```

> **Live Service Safety:** If `VortuVPNCore` is running and `build.ps1` is invoked without Admin privileges, the build still succeeds and places the complete updated client in `dist\VortuVPN-next\`. Apply it from an elevated PowerShell:
> ```powershell
> Stop-Service VortuVPNCore -Force
> Copy-Item 'dist\VortuVPN-next\*' 'dist\VortuVPN' -Recurse -Force
> Start-Service VortuVPNCore
> ```

### Build Outputs (`dist/`)
- `dist/VortuVPN/` (or `dist/VortuVPN-next/`) — Self-contained desktop client, `vortuvpn-core.exe`, `VortuVPN.Wfp.dll`, `wintun.dll`, and portable `openvpn/` runtime
- `dist/server-win-x64/vortuvpn-server.exe` & `dist/linux-amd64/vortuvpn-server` — Server binaries
- `dist/VortuVPN-win-x64.zip` & `dist/VortuVPN-Extension.zip` — Portable release archives

---

## Pairing the Browser Extension
1. Load `extension/` as an unpacked extension in Chrome/Edge (`chrome://extensions` → **Developer Mode** → **Load unpacked**).
2. Open **VortuVPN Desktop** → **Settings** → copy the **Browser Extension Pairing Token**.
3. Open the extension popup in **Desktop VPN** mode, paste the token into the **Pairing token** field, and click **Pair**.

---

## Running Tests Manually

```powershell
# Go engine & server unit tests
cd engine
go test -v ./...

# C# core test suite
dotnet run --project src\VortuVPN.Core.Tests\VortuVPN.Core.Tests.csproj -c Release

# Browser extension syntax & JSON validation
node --check extension\background.js
node --check extension\popup\popup.js
```

---

## Deploying the Self-Hosted Server

### Linux (systemd, hardened)
```bash
sudo bash deploy/install-server.sh
```
The installer enables IPv4 forwarding, tunes socket buffers, configures NAT/`TCPMSS`, and runs `vortuvpn-server` with systemd sandboxing (`NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, `ProtectHome`).

### Docker (least-privilege)
```bash
docker build -f deploy/Dockerfile.server -t vortuvpn-server .
docker run -d --name vortuvpn-server --cap-add=NET_ADMIN --device=/dev/net/tun \
  --sysctl net.ipv4.ip_forward=1 -p 51820:51820/udp -v vortuvpn_cfg:/etc/vortuvpn vortuvpn-server
```

### Managing Peers
```bash
sudo /opt/vortuvpn/vortuvpn-server add-peer --config /etc/vortuvpn/server.json --name laptop --endpoint YOUR_PUBLIC_IP:51820
sudo /opt/vortuvpn/vortuvpn-server list-peers --config /etc/vortuvpn/server.json
sudo /opt/vortuvpn/vortuvpn-server remove-peer --config /etc/vortuvpn/server.json --name laptop
```

---

## License

This project is licensed under the MIT License.
