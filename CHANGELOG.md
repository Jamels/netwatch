# Changelog

All notable changes to NetWatch will be documented in this file.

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
