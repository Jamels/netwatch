# Native macOS CoreWLAN Build & Physical-Device Testing Checklist

> **Important:** Cross-compiling macOS binaries from Linux (`GOOS=darwin CGO_ENABLED=0`) produces a pure-Go binary that uses `system_profiler SPAirPortDataType` and BSD routing sockets. **CGO-disabled macOS cross-compilation is NOT native wireless verification.** Native `CoreWLAN` + `CLLocationManager` verification MUST be performed on physical macOS hardware with `CGO_ENABLED=1`.

## 1. Exact Native macOS Build Instructions (CoreWLAN Enabled)

### Prerequisites
- macOS 13+ (tested target: macOS 14 Sonoma / 15 Sequoia on Apple Silicon or Intel)
- Xcode Command Line Tools (`xcode-select --install`)
- Go 1.27.4+ (`brew install go`)

### Build Commands

```bash
# Clone or unpack the NetWatch repository
cd netwatch

# Verify Xcode CLT / clang is active for CGo
clang --version

# Build native macOS binary with CoreWLAN, CoreLocation, and Foundation linked
CGO_ENABLED=1 go build -ldflags "-s -w \
  -X github.com/Jamels/netwatch/internal/version.Version=v0.1.0 \
  -X github.com/Jamels/netwatch/internal/version.Commit=$(git rev-parse --short HEAD 2>/dev/null || echo none) \
  -X github.com/Jamels/netwatch/internal/version.BuildDate=$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  -o netwatch ./cmd/netwatch

# Run native CGo unit tests and read-only diagnostics
CGO_ENABLED=1 go test -race ./internal/...
./netwatch doctor
```

### macOS Location Services (TCC) Behavior
- CoreWLAN exposes `rssiValue`, `noiseMeasurement`, `transmitRate`, `wlanChannel`, `activePHYMode`, and `security` (`CWSecurity`) without Location Services.
- On macOS 14+, `ssid` and `bssid` return `<redacted>` / `nil` unless your terminal app (Terminal.app, iTerm2, Ghostty, WezTerm) is authorized under **System Settings -> Privacy & Security -> Location Services**.
- When unauthorized, NetWatch reports `SSID` / `BSSID` as `permission_denied` rather than fabricating values, while continuing to measure RF signal, security protocol, channel, link rate, gateway MAC/vendor, and latency.

---

## 2. Physical-Device Testing Checklist (v0.1.0)

Run these checks on real hardware (macOS laptop with native `CGO_ENABLED=1` build, and Linux laptop with Wi-Fi + `nl80211`):

### A. Launch & Guided Menu
- [ ] Run `./netwatch` with no arguments: verify the Main Menu opens with a live connection bar and 5 numbered workflows (`1`–`5`).
- [ ] Press `1`–`5` (plus `A` for Device Names and `D` for Demo) and verify quitting each sub-workflow (`Q` / `Esc`) returns cleanly to the Main Menu.
- [ ] Press `0`, `Q`, or `Esc` from the Main Menu to exit cleanly.

### B. Wi-Fi, Security & Router Identification
- [ ] Connect to a Wi-Fi network and run `./netwatch doctor`: verify `Wireless` reports `CoreWLAN` (macOS) or `nl80211` (Linux), `Gateway/OUI` resolves gateway MAC + IEEE OUI vendor, and `OUI Database` reports `40,633` entries.
- [ ] Start a Building Survey (`1` or `./netwatch survey --name device-check --upnp`):
  - [ ] Verify connected **SSID**, **Security** (e.g., `WPA3 Personal` / `WPA2`), **Router identity**, and **Connection Status** (`[ONLINE]`) are immediately visible in the header.
  - [ ] Press `I` to open the Identity Inspector and confirm provenance sources (`[corewlan]` / `[nl80211]`, `[ieee-oui]`, `[upnp-igd]`, `[bsd-route]` / `[arp]`).
- [ ] Test **Location Services denied** on macOS (revoke terminal Location Services temporarily): verify `SSID`/`BSSID` show `Restricted` / `permission_denied` while RSSI, Noise, Channel, Security, Link Rate, and Gateway RTT continue updating.

### C. Aliases & Privacy Separation
- [ ] Press `A` inside Survey and assign an AP alias and a Router alias; verify they appear immediately in the live view.
- [ ] Open Main Menu -> `A` (Device Names): verify list, add, edit, and delete persist to `~/.config/netwatch/config.toml` (`0600` permissions).
- [ ] Press `S` (or launch with `--privacy`): verify `[PRIVACY]` badge appears and live SSID, BSSID, MAC, Gateway IP, and aliases are masked.
- [ ] Export the recorded survey (`./netwatch export latest --format bundle`) WITHOUT `--raw-identifiers`: verify exported `report.md`, `samples.csv`, and SQLite DB contain `NET-01`, `AP-01`, `GW-01`, `MAC-01` and **zero** raw SSIDs, BSSIDs, IPs, or manual aliases.

### D. Roaming, Topology & Degradation
- [ ] Walk between two access points on a mesh network: verify `ap_roam` event fires and `samples.csv` / `report.md` record the AP sequence.
- [ ] Switch to a different SSID or plug in Ethernet / connect a VPN: verify `network_change` / `route_change` / `[ETHERNET]` / `[VPN OVER WI-FI]` topology notes update accurately without fabricating RF metrics on wired Ethernet.
- [ ] Test `netwatch replay latest` and `netwatch compare` across two sessions.

### Network smoke tests

Default latency tests use a deterministic ping-worker fixture and real loopback TCP measurement. They do not assume a specific gateway or an ICMP-permitting network. The wired fixture also records measured RTTs to temporary SQLite and verifies redacted JSON/CSV exports without fabricated RSSI.

On an authorised wired network, opt in to actual gateway/endpoint probes (choose a reachable IPv4 address you are authorised to test):

```bash
NETWATCH_LIVE_SMOKE=1 NETWATCH_SMOKE_TARGET=<authorised-ip> go test ./internal/probes ./tests -run 'TestLiveAutoProberOnVM|TestLiveMonitorOnVMWithPrivacyDefault'
```

On a Linux host, `NETWATCH_LIVE_SMOKE=1 go test ./internal/platform/linux -run TestLiveLinuxProviderOnVM` additionally checks real interface metadata. Doctor/interface tests inspect the host without external DNS and can be omitted during strictly fixture-only validation.
