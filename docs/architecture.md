# NetWatch Architecture

NetWatch separates hardware discovery, active probing, transparency checks, event detection, persistence, analytics, and rendering into decoupled packages with strict one-way dependencies.

## Data & Control Flow

```text
  platform.Provider ──────┐   internal/oui (40,633 IEEE MA-L) & config.Aliases
  (nl80211/iw/CoreWLAN)   │          │
                          ├──► sampling.Engine ──┬──► Live View (TUI, unless --privacy / [S])
  probes.LatencyProber ───┤    (1s tick, single- │
  probes.DNSProber        ┤     flight guards)   └──► privacy.Pseudonymizer ──► events.Detector
  probes.DiscoverUPnP     ┘                           (AP-01, NET-01, GW-01, MAC-01 before DB)
   (opt-in read-only)                                           │                      │
                                                                ▼                      ▼
  transparency.RunAudit ──► privacy + SanitizeAuditReport ──► storage.Store (SQLite WAL)
                                                                │
                                                 ┌──────────────┴──────────────┐
                                                 ▼                             ▼
                                        statistics + report             tui (Bubble Tea v2)
                                     (Markdown/CSV/JSON/SVG)      (Menu, Network Check, Monitor,
                                                                   Policy History, Replay, Doctor)
```

## Concurrency & Resilience Model

- **Sampling Engine (`internal/sampling/engine.go`)**:
  - Driven by an injectable `Clock` (real or deterministic fake clock).
  - Runs gateway, external, and detached opt-in UPnP IGD discovery probes concurrently with bounded per-probe timeouts (`<= 80%` of sampling interval), never blocking the main 1s sampling tick.
  - Enforces per-probe `atomic.Bool` single-flight guards so hung or unreachable endpoints never pile up goroutines.
  - Produces paired `SampleUpdate{Live, Stored}` frames so the live dashboard can show local identifiers/aliases when privacy mode is off while persisted SQLite rows and exports remain pseudonymized by default.
  - Enriches AP BSSIDs and gateway MACs via the embedded offline IEEE MA-L OUI database (`internal/oui`) and classifies AP vs. gateway topology without guessing router models from MAC addresses.
  - Detects wall-clock jumps (`> 2.5x` interval) from sleep/wake or throttling, setting `Delayed=true`, `MissedBefore`, and emitting `recording_gap`.
  - Uses bounded `RingBuffer[T]` instances for live TUI history so memory remains constant during 24h+ runs.
- **Transparency Auditor (`internal/transparency/`)**:
  - Runs bounded DNS resolution checks, approved TCP/port reachability (`:80`, `:443`, `:853`, `:22`), TLS certificate verification checks, proxy env/header inspection, and no-redirect captive-portal probes.
  - Tags every finding explicitly as `observed`, `inferred`, `theoretical`, or `unknown` without attributing active traffic logging merely from network visibility.
- **TUI (`internal/tui/`)**:
  - Elm-architecture models (`MenuModel`, `TransparencyModel`, `DashboardModel`, `PoliciesModel`, `ReplayModel`, `SessionsModel`, `AliasManagerModel`, `DoctorViewModel`) consume background updates via non-blocking `tea.Cmd`s.
  - Inline modals (`M` Mark room, `I` Details, `A` Device Names, `D` Stats, `E` Export, `?` Help) and live `S` Screen-Sharing Privacy toggle never block background sampling.
  - Responsive layouts adapt across compact (`50x15` / `80x24`), medium (`100x30`), and wide (`120x40+`) terminals with a consolidated 2-line Connection Strip and clamped output widths (`lipgloss.Width` / `ansi.Truncate`).
- **Persistence (`internal/storage/`)**:
  - Pure-Go SQLite (`modernc.org/sqlite`) configured with `WAL` mode, `synchronous=NORMAL`, `foreign_keys=ON`, `MaxOpenConns(1)`, and `0600` file permissions.
  - Normalized tables: `schema_migrations`, `sessions`, `session_configs`, `capabilities`, `location_markers`, `samples`, `events`, and `policy_audits`.
  - Incremental per-sample commits ensure unexpected crashes preserve recorded samples; `Open()` automatically recovers unclosed `'recording'`/`'paused'` sessions as `'interrupted'`.


### Endpoint diagnostic engine

`internal/diagnose/` contains the imported, MIT-licensed TRACR engine (cached upstream commit `1172e04`). The root CLI and option 6 route to its existing interactive interface and nested commands; it has its own redacted reports, storage and retention settings. Histories are deliberately separate and existing data is not migrated.
