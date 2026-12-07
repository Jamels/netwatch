# Changelog

All notable changes to NetWatch will be documented in this file.

## [Unreleased]

### Changed
- **Human-Centred TUI, Copy & Docs Overhaul**:
  - Switched default theme to restrained `minimal` (`cyberpunk` remains opt-in via `--theme cyberpunk`) with clean rounded borders and updated SVG report colors.
  - Streamlined the Main Menu to 5 primary workflows (`1 Network Check`, `2 Live Monitor`, `3 Policy History`, `4 Recorded Sessions`, `5 System Check`) plus one-key secondary shortcuts (`A` Device Names, `D` Demo, `S` Privacy, `U` UPnP).
  - Consolidated redundant hardware cards into a 2-line Connection Strip, fixed replay footer/keybinding consistency (`Esc` back, Replay controls), wrapped audit findings on word boundaries, grouped CLI help commands, and consolidated documentation.

### Added
- **Network Transparency & Restriction Analysis**:
  - Bounded, non-invasive transparency auditor (`internal/transparency`, `netwatch audit`, Main Menu `1`) covering DNS filtering/sinkholing, approved protocol reachability (`:80`, `:443`, `:853`, `:22`), TLS certificate inspection, local/transparent proxy indicators, and captive portal redirection checks.
  - Epistemic evidence tagging (`observed`, `inferred`, `theoretical`, `unknown`) on every finding, separating directly measured facts from technical operator visibility.
  - `[transparency]` configuration section in `config.toml` (`TransparencyConfig`) for approved DNS domains, TLS targets, HTTP check URL, protocol targets, timeouts, and system proxy checks.
- **Policy History & Cross-Network Comparison**:
  - SQLite WAL schema v2 (`policy_audits` table) with deterministic policy fingerprinting and `transparency.SanitizeAuditReport` pre-storage redaction.
  - `netwatch policies list` / `netwatch policies diff` CLI commands and interactive `PoliciesModel` (Main Menu `3`) for comparing network policies over time and across networks.
- **Survey Intelligence & Trends**:
  - Signal quality distribution buckets, signal-conditioned performance, Pearson correlations (`n >= 8`), per-location health status, channel congestion summaries, and multi-session regression trends (`netwatch trends`, `[D]` TUI modal).

## [v0.1.0] — Release Candidate

### Added
- **Guided Interactive Main Menu**: Launching `netwatch` opens a persistent, numbered workflow menu (`1` Building Survey, `2` Live Monitor, `3` Synthetic Demo, `4` Alias Manager, `5` Sessions & Replay, `6` System Doctor, `0` Exit) with a live connection preview bar and session toggles (`S` privacy, `U` UPnP).
- **Network, AP & Router Identification**:
  - Immediate visibility of connected SSID, security protocol, Wi-Fi standard, band/channel, negotiated link rate, AP BSSID + manufacturer, default gateway IP/MAC, and router manufacturer/model in the dashboard header and dedicated cards.
  - Embedded offline IEEE MA-L OUI database (`40,633` entries) with locally administered/multicast MAC guards (`Unknown`, never guessing router models from MACs).
  - Opt-in read-only UPnP IGD discovery (`--upnp`, gateway-IP-matched, redirect-refusing, 64 KiB XML cap).
  - Interactive AP & Router Alias Manager (`[A]` modal + Main Menu `4` + `netwatch alias` CLI).
- **Split Live vs. Recording Privacy**:
  - Live dashboard displays local network names/aliases by default while SQLite recordings, exports, `doctor`, and `interfaces` remain pseudonymized unless `--raw-identifiers` is passed.
  - Screen-Sharing Privacy Mode (`--privacy` / `[S]` toggle with `[PRIVACY]` badge) masks all live identifiers on demand.
- **Change & Roam Detection**: Deterministic detection of AP roaming (`ap_roam`), SSID transitions (`network_change`), and gateway IP/MAC changes (`route_change`).
- **Persistence, Analytics & Reports**: Pure-Go SQLite WAL storage with crash recovery, interactive session replay (`netwatch replay`), before/after comparisons (`netwatch compare`), and sanitized Markdown, RFC 4180 CSV, JSON, and SVG chart bundle exports (`netwatch export`).
- **Cross-Platform Telemetry**: Linux `nl80211` + `iw` + `/proc/net/arp` / `ip neigh` and macOS native CoreWLAN CGo + `CLLocationManager` + BSD routing socket `RTF_LLINFO` (with `CGO_ENABLED=0` `system_profiler` fallback).
