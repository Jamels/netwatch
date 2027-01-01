# NetWatch

**Know your network.**

NetWatch checks what a Wi-Fi or wired network exposes, blocks, or alters, and monitors signal quality and latency over time. Everything runs locally from a single Go binary with privacy-first defaults—raw SSIDs, MAC addresses, and IPs are pseudonymized before touching disk or reports unless you explicitly opt in.

<p align="center">
  <img src="docs/screenshots/main-menu.png" alt="NetWatch Main Menu" width="850">
</p>

## Quick Start

Build from source (Go 1.27.4+):

```bash
make build
```

Launch the interactive terminal interface:

```bash
./netwatch
```

Try the layout with clearly labeled synthetic data before running live probes:

```bash
./netwatch demo
```

Or run a quick non-interactive check of your current connection:

```bash
./netwatch audit
```

## What You Can Do

- **Check a network before trusting it (`Network Check` / `audit`)** — Inspect DNS filtering or sinkholing, reachable service ports (`80`, `443`, `853`, `22`), TLS certificate verification and interception clues, transparent proxies, and captive portals. Every finding clearly labels whether it is directly observed, inferred, theoretical, or unknown.
- **Monitor stability or map a space (`Live Monitor` / `monitor` / `survey`)** — Track gateway latency, external RTT, packet loss, and Wi-Fi signal quality (`RSSI`, noise, band/channel, BSSID, AP/router OUI vendor, and opt-in UPnP hardware details) with debounced roam, drop, and latency spike events.
- **Compare changes across networks and time (`policies`, `compare`, `trends`, `replay`)** — Review saved policy checks side by side, replay recorded sessions timeline-by-timeline, and detect cross-session performance regressions.
- **Export portable reports (`export`)** — Save clean Markdown reports, RFC 4180 CSVs, JSON metadata, and local SVG signal/latency charts with overwrite protection and `0600` file permissions.

<p align="center">
  <img src="docs/screenshots/network-check.png" alt="NetWatch Network Check" width="850">
</p>
<p align="center">
  <img src="docs/screenshots/live-monitor.png" alt="NetWatch Live Monitor" width="850">
</p>

## Everyday Commands

| Command | What It Does |
|---------|--------------|
| `netwatch` | Open the interactive Main Menu |
| `netwatch audit` | Check DNS filtering, ports, TLS certificates, proxies, and captive portals |
| `netwatch monitor` | Watch live network quality and events in the TUI (add `--headless` for CLI-only) |
| `netwatch survey --location Office` | Record a multi-room Wi-Fi and latency survey |
| `netwatch policies diff latest previous` | Compare changes between the two most recent network checks |
| `netwatch replay latest` | Interactively replay the most recent recorded session |
| `netwatch export latest --format bundle` | Export Markdown, CSV, JSON, and local SVG charts to a directory |
| `netwatch diagnose` | Guided endpoint diagnostics using the TRACR engine |
| `netwatch doctor` | Verify routes, permissions, Wi-Fi backend, and probe availability |

See the full **[CLI & Keyboard Reference](docs/cli-reference.md)** for every command, flag, configuration path, and keyboard shortcut.

## Endpoint Diagnostics

The TRACR engine is available in the same binary as NetWatch. Menu option 6 opens
its guided interface; the command line also exposes:

```text
netwatch diagnose demo
netwatch diagnose trace <url>
netwatch diagnose network <url>
netwatch diagnose cert <https-url>
netwatch diagnose survey --profile <profile.json>
netwatch diagnose profile run <profile.json>
netwatch diagnose sessions list
netwatch diagnose export <id>
netwatch diagnose compare <id-a> <id-b>
```

Use only authorised targets. The demo is synthetic and offline.
Diagnostic settings and records are separate from NetWatch survey/policy
history; nothing is migrated from the former TRACR installation. Run
`netwatch diagnose doctor` to display the new storage path. Diagnostics has
its own redacted reports and retention settings; NetWatch's `--db`,
`--config`, `--privacy`, `--raw-identifiers` and `--upnp` flags do not apply
and are rejected when explicitly supplied. The main menu blocks Diagnose
while NetWatch screen-sharing privacy is enabled.

The diagnostic engine is imported from TRACR (cached upstream revision
`1172e04`), with its license preserved in `internal/diagnose/LICENSE`.
Existing NetWatch and TRACR installations and databases need no changes.

NetWatch uses local advisory lock files alongside each database to prevent
a second process from mistaking a recording for an interruption. Keep those
files in place and avoid running an older NetWatch binary against the same
database while the new version is recording. Existing stored audit reports
are not retroactively sanitised; new redacted host labels are session-local,
so comparison of older raw target labels with newer ones may be less precise.



## Privacy & Measurement Principles

- **Privacy before storage**: Raw SSIDs, BSSIDs, gateway MACs, IPs, and custom aliases are hashed into consistent pseudonyms (`NET-01`, `AP-01`, `GW-01`) before being saved to SQLite or exported unless `--raw-identifiers` is explicitly set. Press `S` anytime in the TUI to mask screen output while screen-sharing.
- **No fabricated metrics**: Unsupported hardware metrics (such as RSSI on wired Ethernet or noise floor when unavailable) are marked explicitly rather than guessed or zero-filled. Router models are never guessed from MAC addresses.
- **Bounded, non-invasive checks**: `audit` probes only approved endpoints and never attempts to bypass restrictions or capture third-party traffic.

> **macOS note:** macOS restricts Wi-Fi SSID and BSSID access via Location Services. Grant Terminal/iTerm permission when prompted, or build with CGo enabled per [macOS Build & Testing](docs/macos-build-and-testing.md).

## Documentation

- [CLI & Keyboard Reference](docs/cli-reference.md) — Complete subcommand flags, config files, and TUI shortcuts
- [Privacy & Security](docs/privacy-and-security.md) — Pseudonymization model, file permissions (`0700`/`0600`), and outbound probe policy
- [Platform Capabilities](docs/platform-capabilities.md) — Linux (`nl80211`, `iw`, sysfs) vs. macOS (`CoreWLAN`, BSD routing) vs. wired fallback
- [Statistics & Events](docs/statistics-and-events.md) — Attempted-probe packet loss, nearest-rank P95, and debounced event rules
- [Themes & Accessibility](docs/themes.md) — `minimal` (default), `cyberpunk`, `light`, `mono`, custom TOML, `--no-color`, `--ascii`
- [Architecture](docs/architecture.md) — Package layout, sampling isolation, and SQLite storage model
- [macOS Build & Testing](docs/macos-build-and-testing.md) — CGo CoreWLAN build steps and manual QA checklist
- [Sample Report](docs/sample-report.md) — Generated Markdown report from deterministic demo telemetry
