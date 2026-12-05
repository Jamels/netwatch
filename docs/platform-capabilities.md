# Platform Capabilities & Verification Matrix

NetWatch uses a capability-based `platform.Provider` abstraction (`internal/platform`) so unsupported or permission-restricted metrics degrade cleanly without crashing or fabricating values.

## Verification Status Legend

- **Runtime-Verified**: Executed and verified at runtime on the actual target environment.
- **Compile-Verified**: Compiled cleanly via Go toolchain; runtime execution requires native host hardware/OS.

## Operating System & Metric Matrix

| Capability / Metric | Linux x86_64 | Linux ARM64 | macOS Apple Silicon / Intel (CGo Native) | macOS Cross-Built (`CGO_ENABLED=0`) |
|---|---|---|---|---|
| Interface enumeration & type (`wifi`/`ethernet`/`vpn`) | **Runtime-Verified** (`sysfs + net.Interfaces`) | **Compile-Verified** (`sysfs + net.Interfaces`) | **Compile-Verified** (`net.Interfaces + CoreWLAN`) | **Compile-Verified** (`net.Interfaces + networksetup`) |
| Default route & gateway IP discovery | **Runtime-Verified** (`/proc/net/route` & `ipv6_route`) | **Compile-Verified** (`/proc/net/route` & `ipv6_route`) | **Compile-Verified** (`golang.org/x/net/route` BSD RIB) | **Compile-Verified** (`golang.org/x/net/route` BSD RIB) |
| Gateway MAC resolution | **Runtime-Verified** (`/proc/net/arp` + `ip neigh`; tested on VM `enp0s3`) | **Compile-Verified** (`/proc/net/arp` + `ip neigh`) | **Compile-Verified** (BSD RIB `RTF_LLINFO` + `arp -n` fallback) | **Compile-Verified** (BSD RIB `RTF_LLINFO` + `arp -n` fallback) |
| MAC vendor (OUI) & opt-in UPnP router ID | **Runtime-Verified** (`40,633` offline IEEE MA-L entries + read-only `--upnp` XML probe) | **Compile-Verified** | **Compile-Verified** | **Compile-Verified** |
| Wired / VPN / tunnel operation without root | **Runtime-Verified** (`enp0s3` tested) | **Compile-Verified** | **Compile-Verified** | **Compile-Verified** |
| Wi-Fi RSSI, Channel, Band, TX Rate | Implemented (`nl80211` + `iw` fallback; tested via `iw`/fixture suite; host VM has wired `enp0s3` only) | **Compile-Verified** (`nl80211` + `iw`) | **Compile-Verified** (`CoreWLAN CWInterface`) | **Compile-Verified** (`system_profiler SPAirPortDataType -json` throttled) |
| Wi-Fi SSID & BSSID | Implemented (`nl80211` + `iw`; fixture-tested) | **Compile-Verified** | **Compile-Verified** (requires Location Services auth; reports `permission_denied` if withheld) | **Compile-Verified** (reports `permission_denied` if `<redacted>`) |
| Wi-Fi security protocol | Implemented (`nl80211` RSN AKM + passive `iw scan dump`; fixture-tested) | **Compile-Verified** (`nl80211` + `iw`) | **Compile-Verified** (`CWInterface.security` `CWSecurity` bridge) | **Compile-Verified** (`system_profiler` `spairport_security_mode`) |
| Noise floor & SNR | Driver-dependent (`nl80211 SurveyInfo` / `iw survey dump`; `unsupported` when driver omits) | Driver-dependent | **Compile-Verified** (`CWInterface.noiseMeasurement`) | **Compile-Verified** (`system_profiler` signal/noise) |
| Nearby AP scan (opt-in `--scan-nearby`) | Implemented (`nl80211 AccessPoints` / `iw scan dump`) | **Compile-Verified** | **Compile-Verified** (`scanForNetworksWithName`) | Unsupported without native CGo CoreWLAN |
| Latency probing (Gateway & External) | **Runtime-Verified** (auto-falls back from `udp4` ICMP to persistent streaming `ping` when `ping_group_range` restricts unprivileged sockets) | **Compile-Verified** (`icmp-dgram` / `icmp-raw` / `icmp-ping` / opt-in `tcp-connect`) | **Compile-Verified** (`icmp-dgram` / `icmp-ping` / opt-in `tcp-connect`) | **Compile-Verified** (`icmp-dgram` / `icmp-ping` / opt-in `tcp-connect`) |
| DNS lookup latency (`net.Resolver`) | **Runtime-Verified** | **Compile-Verified** | **Compile-Verified** | **Compile-Verified** |
| Local throughput (`--iperf-server` opt-in) | Implemented & JSON parser unit-tested (`iperf3` binary optional) | Implemented | Implemented | Implemented |
| SQLite persistence (`modernc.org/sqlite`) | **Runtime-Verified** (pure Go, zero CGo) | **Compile-Verified** (pure Go) | **Compile-Verified** (pure Go) | **Compile-Verified** (pure Go) |

## macOS Notes: CoreWLAN, Location Services, and Deprecated `airport`

- **Why `/usr/libexec/airport` is NEVER used**: Apple deprecated and removed `/usr/libexec/airport` in macOS Sonoma 14.4+. NetWatch never executes or parses `airport`.
- **Location Services & TCC behavior on macOS 14+/15+**:
  - CoreWLAN exposes `rssiValue`, `noiseMeasurement`, `transmitRate`, `wlanChannel`, `activePHYMode`, and `security` (`CWSecurity`) directly without root or Location Services.
  - However, macOS TCC withholds `ssid` and `bssid` (returning `nil` or `<redacted>`) unless the calling terminal or signed app bundle has been granted **Location Services** permission.
  - NetWatch checks `[CLLocationManager authorizationStatus]` passively without triggering blocking modal prompts or loops: when `SSID`/`BSSID` are redacted by TCC, NetWatch keeps recording RF signal, security protocol, channel, gateway MAC/vendor, latency, and loss accurately while reporting `SSID`/`BSSID` status as `permission_denied` with remediation guidance.
- **Bundled Signed Helper Trade-off**:
  - Shipping an extra `.app` helper bundle signed with an Apple Developer ID certificate would let TCC track a dedicated bundle ID across CLI updates, at the cost of requiring macOS `.app` bundle installation, Info.plist usage descriptions, and Developer ID notarization infrastructure.
  - NetWatch prioritizes zero-friction single-binary CLI distribution (`brew` / archive download) while isolating `internal/platform/darwin/corewlan_cgo.go` cleanly so an optional signed helper can be swapped behind `platform.Provider` if needed in the future.

## Linux Notes: `nl80211`, `iw`, and Unprivileged ICMP

- **Primary Wireless Backend**: `github.com/mdlayher/wifi` communicates directly with the Linux kernel over `nl80211` generic netlink without spawning subprocesses or requiring NetworkManager.
- **Fallback**: If `nl80211` is unavailable or omits fields like channel width, security protocol, or survey noise floor, NetWatch falls back cleanly to `iw` if installed.
- **Gateway MAC & LAA Guard**: NetWatch resolves the default gateway's L2 MAC via `/proc/net/arp` (and `ip neigh` fallback on IPv6), looks up manufacturers offline against the embedded IEEE MA-L OUI database (`40,633` entries), and explicitly marks locally administered or multicast MACs as `Unknown` rather than guessing hardware vendors or models.
- **ICMP Permissions**: On Linux hosts where `/proc/sys/net/ipv4/ping_group_range` excludes the current user (e.g. `1 0` on hardened kernels/containers), unprivileged `udp4` ICMP sockets return `EACCES`. NetWatch automatically detects this and uses a persistent streaming `/usr/bin/ping` worker (`cap_net_raw=ep`) per target rather than spawning a subprocess every second or requiring root.
