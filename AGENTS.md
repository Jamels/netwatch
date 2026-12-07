# AGENTS.md — NetWatch Engineering Guide

Repository: `github.com/Jamels/netwatch`  
Binary: `netwatch`  
Tagline: `Know your network.`

## Verified Commands

- Build binary:
  ```bash
  make build
  # or: go build -o netwatch ./cmd/netwatch
  ```
- Run full test suite with race detector:
  ```bash
  make test-race
  # or: go test -race -count=1 ./...
  ```
- Static analysis:
  ```bash
  make vet
  # or: go vet ./...
  ```
- Cross-compile pure-Go targets (Linux amd64/arm64, macOS amd64/arm64):
  ```bash
  make cross-build
  ```
- Regenerate synthetic demo report example:
  ```bash
  make demo-report
  ```

## Architecture & Package Boundaries

```text
cmd/netwatch/          Thin entrypoint -> cli.Execute() + structured exit codes
internal/
  version/             Build version/commit/date metadata
  network/             Core measurement, capability, session, marker, and event structs
  oui/                 Offline embedded IEEE MA-L OUI vendor lookup (40,633 entries) & LAA/multicast guard
  privacy/             Pseudonymizer (before storage) & terminal/Markdown/CSV/filename/path sanitizers
  config/              TOML configuration, AP/router aliases, validation, XDG/macOS directories (0700/0600)
  theme/               Cyberpunk/Minimal/Light/Mono/custom themes, ASCII glyphs, NO_COLOR/colorprofile
  platform/            OS abstraction Provider, 802.11 frequency/channel helpers, interface/topology classification
    detect/            OS-specific Provider factory (breaks package cycles)
    linux/             /proc/net/route + sysfs + nl80211 (mdlayher/wifi) + iw fallback + ARP/neigh gateway MAC
    darwin/            BSD routing socket (x/net/route, RTF_LLINFO) + CoreWLAN CGo bridge + system_profiler nocgo fallback
    stub/              Thread-safe deterministic mock Provider for tests
  probes/              Bounded latency probes (ICMP/ping/TCP), DNS, opt-in public IP, read-only UPnP IGD discovery, iperf3
  events/              Stateful debounced, hysteresis-driven deterministic event detector (incl. network & gateway changes)
  sampling/            Injectable Clock, RingBuffer[T], Engine (live/stored split, single-flight probes), DemoScenario
  storage/             Versioned SQLite WAL schema (modernc.org/sqlite), incremental writes, crash recovery
  statistics/          Descriptive stats, nearest-rank P95, attempted-probe loss, observations vs potential explanations, comparisons
  report/              Portable Markdown, RFC 4180 CSV, JSON, local SVG charts, bundle export + overwrite protection
  transparency/        Bounded, non-invasive DNS/protocol/TLS/proxy/captive audit & epistemic visibility model
  tui/                 Bubble Tea v2 + Lip Gloss v2 + Bubbles v2 transparency dashboard, survey, alias/identity/dist modals
  cli/                 Cobra commands (audit, policies, survey, monitor, trends, alias, doctor), TTY gating, completions
tests/                 Black-box binary end-to-end integration tests
docs/                  CLI reference, architecture, capabilities matrix, statistics/events spec, privacy/security spec, screenshots
```

## Non-Negotiable Engineering Rules

1. **Charm v2 Only**:
   - Import ONLY `charm.land/bubbletea/v2`, `charm.land/lipgloss/v2`, and `charm.land/bubbles/v2`.
   - Never add `github.com/charmbracelet/bubbletea`, `github.com/charmbracelet/lipgloss`, or `github.com/charmbracelet/bubbles` v1 modules.
   - `tea.Model.View()` returns `tea.View` (`tea.NewView(...)`), keyboard messages match `tea.KeyPressMsg`, spacebar `msg.String()` is `"space"`.

2. **TUI / Probe Isolation**:
   - Never run blocking network probes, SQLite queries, or subprocesses directly inside `Model.Update` or `Model.View`.
   - Sampling runs on its own `sampling.Engine` goroutine with per-probe single-flight atomic guards and bounded timeouts, communicating via buffered channels.

3. **Privacy-Before-Storage**:
   - `privacy.Pseudonymizer.SanitizeSample` and `transparency.SanitizeAuditReport` MUST run BEFORE stored samples, policy audits, or events are written to SQLite, ring history, or exports; transient `Event.LiveMessage` (`json:"-"`) is stripped before storage/exports.
   - Raw SSIDs, BSSIDs, MACs (including `gateway_mac`), IPs, and manual AP/router aliases are NEVER stored or exported unless `--raw-identifiers` / `raw_identifiers = true` is explicitly configured; interactive live TUI displays local identifiers by default unless `--privacy` / `[S]` Screen-Sharing Privacy Mode is enabled.
   - Pass untrusted strings through `privacy.SanitizeTerminal`, `privacy.SanitizeMarkdown`, `privacy.SanitizeCSVCell`, and `privacy.SanitizeFilename`.
   - Enforce `0700` directory and `0600` file permissions on DB, config, and exported artifacts.

4. **Measurement Integrity (No Fabrication)**:
   - Never fabricate metrics (e.g., noise floor or RSSI on wired interfaces) and NEVER guess router models from MAC addresses. Mark unsupported, permission-denied, unavailable, and timed-out probes distinctly using `network.MetricStatus`, and display `Unknown` with provenance source when hardware metadata is unavailable.
   - Packet loss MUST use attempted probes (`ok + timeout + error`) as its denominator; never treat `unsupported`/`unavailable`/`permission_denied` as packet loss.
   - Never describe consecutive mean absolute RTT difference (`MeanAbsDiff`) as RFC 3550 jitter.
   - Keep `Observations` strictly factual and separate from hedged `PotentialExplanations`.
   - Synthetic `netwatch demo` output MUST remain explicitly labeled (`IsDemo=true`, `[SYNTHETIC DEMO]`) and must never silently substitute for failing real probes.

5. **Epistemic Discipline & Non-Invasive Probing**:
   - Transparency findings MUST explicitly tag `observed`, `inferred`, `theoretical`, or `unknown` (`transparency.EvidenceLevel`).
   - NEVER claim a network operator is actively logging traffic merely because they technically could.
   - Use only bounded, non-invasive probes against approved destinations; NEVER implement restriction circumvention or collect other users' traffic.
