# NetWatch Architecture

NetWatch separates measurement collection, signal/latency probing, event detection, persistence, analytics, and rendering into decoupled packages with strict one-way dependencies.

## Data & Control Flow

```text
  platform.Provider ──┐   internal/oui (40,633 IEEE MA-L) & config.Aliases
  (nl80211/iw/CoreWLAN)│          │
                       ├──► sampling.Engine ──┬──► Live View (TUI, unless --privacy / [S])
  probes.LatencyProber─┤    (1s tick, single- │
  probes.DNSProber     ┤     flight guards)   └──► privacy.Pseudonymizer ──► events.Detector
  probes.DiscoverUPnP  ┘                           (AP-01, NET-01, GW-01, MAC-01 before DB)
   (opt-in read-only)                                        │                      │
                                                             ▼                      ▼
                                                   storage.Store (SQLite WAL) ◄─────┘
                                                             │
                                              ┌──────────────┴──────────────┐
                                              ▼                             ▼
                                     statistics + report             tui (Bubble Tea v2)
                                  (Markdown/CSV/JSON/SVG)      (Dashboard, Inspector, Replay)
```

## Concurrency & Resilience Model

- **Sampling Engine (`internal/sampling/engine.go`)**:
  - Driven by an injectable `Clock` (real or deterministic fake clock).
  - Runs gateway, external, and detached opt-in UPnP IGD discovery probes concurrently with bounded per-probe timeouts (`<= 80%` of sampling interval), never blocking the main 1s sampling tick.
  - Enforces per-probe `atomic.Bool` single-flight guards so hung/blackholed endpoints never pile up goroutines.
  - Produces paired `SampleUpdate{Live, Stored}` frames so live display retains local identifiers/aliases when Screen-Sharing Privacy Mode is off while persisted SQLite rows and exports remain pseudonymized by default.
  - Enriches AP BSSIDs and gateway MACs via the embedded offline IEEE MA-L OUI database (`internal/oui`) and classifies AP vs. gateway topology without ever guessing router models from MAC addresses.
  - Detects wall-clock jumps (`> 2.5x` interval) from sleep/wake or throttling, setting `Delayed=true`, `MissedBefore`, and emitting `recording_gap`.
  - Uses bounded `RingBuffer[T]` instances for live TUI history so memory remains constant during 24h+ headless runs.
- **TUI (`internal/tui/`)**:
  - Elm-architecture `DashboardModel` and `ReplayModel` consume buffered `SampleUpdate`/event channels via non-blocking `tea.Cmd`s.
  - Inline modals (`M` Mark Location, `I` Identity Inspector, `A` Assign AP/Router Alias, `E` Export, `?` Help) and live `S` Screen-Sharing Privacy toggle never block background sampling.
  - Responsive layout switches cleanly across compact (`50x15` / `80x24`), medium (`100x30`), and wide (`120x40`, `160x50+`) breakpoints, separating `NETWORK & TOPOLOGY`, `ACCESS POINT & WI-FI`, and `ROUTER & GATEWAY` while clamping output to terminal cell width (`lipgloss.Width` / `ansi.Truncate`).
- **Persistence (`internal/storage/`)**:
  - Pure-Go SQLite (`modernc.org/sqlite`) configured with `WAL` mode, `synchronous=NORMAL`, `foreign_keys=ON`, `MaxOpenConns(1)`, and `0600` file permissions.
  - Normalized tables: `schema_migrations`, `sessions`, `session_configs`, `capabilities`, `location_markers`, `samples`, `events`.
  - Incremental per-sample commits ensure unexpected crashes preserve recorded samples; `Open()` automatically recovers unclosed `'recording'`/`'paused'` sessions as `'interrupted'`.
