# NetWatch

**Know your network.**

NetWatch is a cross-platform, local-first **network transparency, restrictive network analysis, and privacy awareness** CLI and terminal UI for macOS and Linux. Understand what the networks you connect to restrict (DNS filtering, blocked protocols, TLS certificate interception indicators, proxies, and captive portals), what connection metadata may be observable to network operators (clearly separating observed evidence, inferred behavior, theoretical visibility, and unknown capabilities), and how connection policies change over time — backed by supporting Wi-Fi RF surveying, hardware identification, and latency monitoring.

## How NetWatch Differs from Existing Tools

| Tool | Primary Strength | How NetWatch Complements / Differentiates |
|---|---|---|
| `wavemon` | Live Linux ncurses Wi-Fi stats | Cross-platform (macOS + Linux), centers on network transparency & policy auditing while pairing RF stats with gateway/external/DNS probes, SQLite history, and Markdown reports |
| `mtr` / `trippy` | Continuous per-hop traceroute | Pairs local-hop vs. upstream latency isolation with DNS/TLS/proxy/captive transparency audits and deterministic diagnostics |
| `gping` | Real-time ping graphs | Adds multi-metric telemetry (RSSI, SNR, link rate, GW + Ext + DNS RTT, packet loss), policy fingerprinting, and report generation |
| `NetSpot` / `WiFi Explorer` | Commercial GUI site surveys & heatmaps | Open-source, keyboard-first CLI/TUI with zero accounts, privacy-preserving pseudonymization by default, and Git/Obsidian-ready Markdown exports |
| `iperf3` | Active bulk throughput benchmarking | Non-invasive transparency probes + passive metadata by default; optionally invokes `iperf3` only when explicitly requested with `--iperf-server` |

## Core Workflow

1. Launch NetWatch (`netwatch`) to open the persistent, guided numbered main menu (`1` Network Transparency Audit, `2` Policy History & Compare, `3` Building Survey, `4` Live Monitor, `5` Synthetic Demo, `6` Alias Manager, `7` Sessions & Replay, `8` System Doctor).
2. Choose `1` (or run `netwatch audit`) to run a bounded, non-invasive transparency check against approved destinations (DNS filtering, protocol reachability, TLS cert chain inspection, local/transparent proxies, and captive portals) and view epistemic `[OBSERVED]` / `[INFERRED]` / `[THEORETICAL]` / `[UNKNOWN]` findings.
3. Choose `2` (or run `netwatch policies list` / `netwatch policies diff`) to track policy changes over time and compare authorized networks.
4. Use supporting **Building Survey** (`3`) and **Live Monitor** (`4`) modes to inspect live SSID, security, router identity, connection status, RSSI, gateway/external latency, and room markers (`[M]`).
5. Export standalone Markdown reports, policy comparisons, or full chart bundles:
   ```bash
   netwatch audit --format markdown --output audit.md
   netwatch policies diff previous latest --format markdown
   netwatch export latest --format bundle
   ```

## Installation & Building From Source

### Homebrew (macOS & Linux)

A ready-to-use formula is provided at [`packaging/homebrew/netwatch.rb`](packaging/homebrew/netwatch.rb). For native macOS **CoreWLAN** Wi-Fi telemetry (`CGO_ENABLED=1`), build from source or use `--HEAD`:

```bash
brew install --build-from-source ./packaging/homebrew/netwatch.rb
```

### Building From Source

Requires Go 1.26+ (or Go 1.24+ with `GOTOOLCHAIN=auto`). Pure Go on Linux (`CGO_ENABLED=0` works cleanly); native CGo builds on macOS link against `CoreWLAN`, `CoreLocation`, and `Foundation`. See [docs/macos-build-and-testing.md](docs/macos-build-and-testing.md) for exact native macOS CoreWLAN build instructions and the physical-device testing checklist.

```bash
git clone https://github.com/Jamels/netwatch.git
cd netwatch
make build
./netwatch doctor
```

## CLI Reference

```text
netwatch                              Launch persistent guided numbered main menu
netwatch audit [flags]                Run non-invasive network transparency & restriction audit
netwatch policies <list|diff>         List policy audits or compare authorized networks
netwatch survey [flags]               Start live interactive (or headless) building survey
netwatch monitor [flags]              Monitor stability (interactive or --headless)
netwatch demo [flags]                 Synthetic multi-room walkthrough (explicitly labeled)
netwatch sessions [flags]             List or prune SQLite sessions
netwatch inspect <session-id>         Inspect session stats, markers, and events
netwatch replay <session-id>          Replay a recorded session in the TUI
netwatch compare <a> <b>              Compare two sessions (text, markdown, json)
netwatch trends [flags]               Analyze historical trends & regressions
netwatch export <session-id>          Export markdown, csv, json, or bundle
netwatch delete <session-id>          Delete a recorded session (--yes for non-TTY)
netwatch alias <subcommand>           Manage manual AP & router aliases (list/set-ap/set-router/remove)
netwatch interfaces                   List interfaces and default route (redacted by default)
netwatch doctor                       Read-only environment, permission, and probe check
netwatch version                      Show build & runtime version
netwatch completion [bash|zsh|fish]   Generate shell completion scripts
```

Global flags: `--theme <cyberpunk|minimal|light|mono|custom>`, `--no-color`, `--ascii`, `--config <path>`, `--db <path>`, `--privacy` (mask live TUI identifiers for screen sharing), `--upnp` (opt-in read-only router IGD discovery), `--raw-identifiers` (store/export unredacted identifiers).

### Examples

```bash
netwatch survey --name home-survey --location Office
netwatch --upnp --privacy
netwatch alias set-ap 02:11:22:33:44:55 "Office AP"
netwatch alias set-router 192.0.2.1 "Edge Gateway"
netwatch monitor --headless --duration 30m --interval 2s
netwatch export latest --format markdown --output report.md
netwatch export latest --format bundle --output ./home-survey-bundle
netwatch compare latest previous --format markdown
netwatch --theme minimal --ascii
```

## Keyboard Shortcuts (Dashboard)

| Key | Action |
|---|---|
| `M` | Mark physical location (sampling continues uninterrupted) |
| `I` | Open Network & Topology Identity Inspector |
| `D` | Open Signal Distribution, Location Health & Correlations |
| `A` | Assign/manage friendly name aliases for APs & routers |
| `S` | Toggle Screen-Sharing Privacy Mode (`[PRIVACY]` badge) |
| `R` | Start or stop SQLite recording |
| `P` | Pause or resume sampling |
| `E` | Export session (`markdown`, `csv`, `json`, `bundle`) |
| `Tab` | Cycle panel focus |
| `Left` / `Right` | Cycle single-chart telemetry series (RSSI / GW / Ext / Loss) |
| `Up` / `Down` | Scroll event log |
| `?` | Show keyboard shortcuts |
| `Esc` | Dismiss active dialog |
| `Q` / `Ctrl+C` | Safely stop and exit |

## Privacy & Security

NetWatch separates **live local visibility** from **recording/export privacy**: the interactive dashboard displays your actual local SSID, AP BSSID/vendor, gateway IP/MAC, router maker/model, and manual aliases locally by default (press `S` or pass `--privacy` to mask everything for screen sharing), while SQLite recordings, exports, `doctor`, and `interfaces` pseudonymize SSIDs (`NET-01`), BSSIDs (`AP-01`), MACs (`MAC-01`), IPs (`GW-01`, `LOCAL-IP-01`, `PUB-IP-01`), and strip manual aliases unless `--raw-identifiers` is explicitly passed. SQLite databases, configs, and exported files use owner-only (`0600`) permissions. See [docs/privacy-and-security.md](docs/privacy-and-security.md).

## Documentation

- [Architecture](docs/architecture.md)
- [Platform Capabilities Matrix](docs/platform-capabilities.md)
- [Statistics & Event Detection](docs/statistics-and-events.md)
- [Privacy & Security](docs/privacy-and-security.md)
- [Themes & Accessibility](docs/themes.md)
- [Native macOS CoreWLAN Build & Testing Checklist](docs/macos-build-and-testing.md)
- [Sample Synthetic Report (`netwatch demo`)](docs/sample-report.md)
- [Development Roadmap & Backlog](docs/ROADMAP.md)
- [Contributor Guide](AGENTS.md)
- [Changelog](CHANGELOG.md)
- [Third-Party Notices & OUI Licensing](THIRD_PARTY_NOTICES.md)

## License

MIT — see [LICENSE](LICENSE).
