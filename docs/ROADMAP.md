# NetWatch Development Roadmap & Prioritized Backlog

This document tracks NetWatch's **completed capabilities**, **experimental / opt-in probes**, **known platform limitations**, and the **prioritized post-v0.1.0 backlog**. NetWatch prioritizes reliable, non-fabricated measurements over speculative heuristics.

---

## 1. Completed & Verified Capabilities

| Area | Capabilities | Status |
|---|---|---|
| **Network Transparency & Policy Audits** | Non-invasive DNS filtering/sinkhole checks, approved protocol reachability (`:80`, `:443`, `:853`, `:22`), TLS certificate chain inspection (interception indicators), local/transparent proxy & captive portal detection, epistemic `[OBSERVED]`/`[INFERRED]`/`[THEORETICAL]`/`[UNKNOWN]` visibility assessment, `netwatch audit`, `netwatch policies list/diff`, SQLite `policy_audits` history | **Completed** |
| **Guided TUI & Navigation** | Persistent numbered Main Menu (`netwatch`) centered on Transparency & Policy Comparison, live connection preview bar, responsive layouts (`80x24`, `100x30`, `120x40+`), `--no-color`, `--ascii`, 4 built-in themes + custom TOML themes | **Completed** |
| **Network, AP & Router ID** | Connected SSID, security protocol, Wi-Fi standard, band/channel/width, TX/RX link rates, AP BSSID + IEEE OUI vendor (`40,633` offline entries), gateway IP/MAC, topology classification (`INTEGRATED AP/GW`, `SEPARATE AP/GW`, `ETHERNET`, `VPN OVER WI-FI`) | **Completed** |
| **Alias Management** | Interactive Alias Manager (Main Menu `4` + `[A]` 3-tab modal) and `netwatch alias` CLI (`list`, `set-ap`, `set-router`, `remove`), saved with `0600` permissions | **Completed** |
| **Privacy & Security** | Split live-display vs. recording privacy, `[S]` / `--privacy` Screen-Sharing Privacy Mode, per-session deterministic pseudonymization before SQLite storage, terminal/Markdown/CSV/path sanitizers, `0700`/`0600` perms | **Completed** |
| **Surveying & Event Engine** | 1s sampling engine with single-flight guards, manual room markers (`[M]`), debounced hysteresis events (`ap_roam`, `network_change`, `route_change`, `weak_signal`, `high_latency`, `packet_loss`, `dns_failure`, `connection_loss`, `recording_gap`) | **Completed** |
| **Survey Intelligence & Trends** | Signal quality distribution (`[D]`), signal-conditioned latency/loss buckets, Pearson cross-metric correlations, per-location health classification, `netwatch compare`, and `netwatch trends` regression detection | **Completed** |
| **Storage & Reporting** | Pure-Go SQLite WAL persistence with crash recovery, interactive `netwatch replay`, portable Markdown, RFC 4180 CSV, JSON, SVG charts, and `bundle` export | **Completed** |

---

## 2. Experimental & Opt-In Capabilities

These features generate extra local/network traffic or rely on hardware/environment support and are **explicitly opt-in**:

- **UPnP IGD Router Discovery (`--upnp`)**: Read-only SSDP + gateway-IP-matched XML device description (`64 KiB` cap, redirect refusal). Depends on the router exposing UPnP IGD; returns `Unknown` when disabled or unsupported.
- **Nearby AP Scanning & Channel Congestion (`--scan-nearby`)**: Periodic passive/active neighboring BSS scan (`nl80211`/`iw` on Linux, CoreWLAN on native macOS) with co-channel/overlapping-channel congestion summaries.
- **Public IP Change Detection (`--public-ip`)**: Periodic opt-in query to `probes.public_ip_endpoint` (`https://api.ipify.org`) for multi-WAN/failover candidate correlation.
- **Local Throughput Testing (`--iperf-server <host>`)**: On-demand `iperf3` invocation for active bandwidth verification (never run automatically).

---

## 3. Known Platform Limitations

- **macOS Location Services (TCC)**: On macOS 14+, `CoreWLAN` withholds `SSID` and `BSSID` (`permission_denied`) unless the terminal app is authorized in **System Settings -> Privacy & Security -> Location Services**. RF signal, security protocol, channel, link rate, and gateway telemetry continue working without Location Services.
- **macOS `CGO_ENABLED=0` Cross-Builds**: Pure-Go macOS cross-compiles fall back to `system_profiler SPAirPortDataType` (throttled) and omit nearby AP scanning; native `CGO_ENABLED=1` builds on macOS are required for CoreWLAN verification.
- **Linux Driver Noise Floor**: `nl80211` `SurveyInfo` noise floor depends on the kernel Wi-Fi driver; drivers that omit survey noise report `unsupported` cleanly.
- **Linux Unprivileged ICMP**: Containers/kernels with restrictive `ping_group_range` fall back automatically to a persistent streaming `/usr/bin/ping` worker (`cap_net_raw`).

---

## 4. Prioritized Development Backlog

### P1 — Survey Mapping & Multi-Floor Structure
- Optional floor/building grouping metadata on location markers (`floor` / `zone` tags) and coordinate-free adjacency notes.
- Optional user-supplied background floor-plan SVG/image coordinate pinning for local HTML/SVG survey map exports (strictly local, zero cloud uploads).

### P2 — Continuous Monitoring & Local Alert Hooks
- Configurable local alert hooks (desktop notification / webhook / syslog / exit-on-threshold) for 24h+ `netwatch monitor --headless` runs.
- Automatic rolling SQLite retention pruning and daily/hourly summary rollups.

### P3 — Native macOS Packaging & TCC Ergonomics
- Optional signed `.app` helper bundle / Homebrew Cask notarization workflow so macOS TCC Location Services permissions persist cleanly across CLI upgrades.

### P4 — Extended Wi-Fi 6E / Wi-Fi 7 Telemetry
- Enhanced 6 GHz PSC channel / AFC power-mode parsing and Wi-Fi 7 (802.11be) MLO link-aggregation reporting where exposed by `nl80211` and `CoreWLAN`.
