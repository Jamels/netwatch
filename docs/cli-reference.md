# NetWatch CLI & Keyboard Reference

Every CLI command, global flag, storage path, and interactive keyboard shortcut available in `netwatch`.

## Interactive Mode

Running `netwatch` without subcommands launches the interactive Main Menu:

- **`1` Network Check** — Run a bounded check for DNS filtering, blocked ports, TLS certificate issues, proxies, and captive portals.
- **`2` Live Monitor** — Watch live signal quality, gateway latency, internet latency, and packet loss in real time.
- **`3` Policy History** — Review saved network checks and compare changes across locations or time.
- **`4` Recorded Sessions** — Browse saved sessions, launch interactive replay, or inspect summaries.
- **`5` System Check** — Inspect OS capabilities, routes, probe permissions, and dependencies.
- **`6` Endpoint Diagnostics** — Open the TRACR endpoint diagnostic interface.
- **`A` Device Names** — Assign friendly local labels to access points and routers.
- **`D` Try Demo** — Preview the live monitor with clearly labeled `[SYNTHETIC DEMO]` data.
- **`S` Privacy** — Mask network names, MACs, and IP addresses on screen.
- **`U` UPnP** — Toggle opt-in read-only UPnP discovery to identify router hardware.
- **`?` Help / `0` or `Q` or `Esc` Quit** — View shortcuts or exit.

---

## CLI Commands

Commands are grouped to match `netwatch --help`.

### Network Check & Monitoring

| Command | Purpose | Key Flags |
|---------|---------|-----------|
| `netwatch audit` | Run a non-invasive network check and save summary to history | `--format text\|markdown\|json`, `--output <path>`, `--force`, `--no-record` |
| `netwatch policies list` | List saved network checks | `--limit <n>` (default `25`), `--json` |
| `netwatch policies diff <a> <b>` | Compare two saved checks (supports `latest` and `previous`) | `--format text\|markdown\|json`, `--output <path>`, `--force` |
| `netwatch monitor` | Watch live network quality (interactive or headless) | `--duration <dur>`, `--interval <dur>`, `--interface <if>`, `--gateway <ip>`, `--target <host>`, `--dns-target <host>`, `--probe-mode auto\|icmp\|ping\|tcp`, `--name <str>`, `--no-record`, `--headless`, `--json`, `--public-ip`, `--scan-nearby` |
| `netwatch survey` | Record a multi-room Wi-Fi and latency survey | Same probe/session flags as `monitor`, plus `--location <room>`, `--iperf-server <host>` |
| `netwatch demo` | Preview the monitor with synthetic data | `--duration <dur>`, `--interval <dur>`, `--name <str>`, `--headless`, `--json`, `--record` |

### Saved Sessions & Reports

| Command | Purpose | Key Flags |
|---------|---------|-----------|
| `netwatch replay <id>` | Interactively replay a recorded session | `--speed <0.5\|1\|2\|5\|10>` (default `1`), `--location <room>` |
| `netwatch sessions` | List or prune recorded sessions | `--limit <n>` (default `50`), `--prune`, `--prune-older-than <Nd>`, `--json` |
| `netwatch inspect <id>` | Show session stats, markers, and events (`latest` / `previous`) | `--rename-marker <id>=<label>`, `--remove-marker <id>`, `--json` |
| `netwatch compare <a> <b>` | Compare two sessions side by side | `--format text\|markdown\|json`, `--output <path>`, `--force` |
| `netwatch trends` | Analyze multi-session trends and regressions | `--limit <n>` (default `10`), `--format text\|markdown\|json`, `--output <path>`, `--force` |
| `netwatch export <id>` | Export session report or full bundle | `--format markdown\|csv\|json\|bundle` (default `markdown`), `--output <path>`, `--force` |
| `netwatch delete <id>` | Permanently delete a recorded session | `-y`, `--yes` |

### Setup & Diagnostics

| Command | Purpose | Key Flags |
|---------|---------|-----------|
| `netwatch alias list` | List friendly AP and router names | `--json` |
| `netwatch alias set-ap <bssid> <name>` | Assign a friendly name to an AP BSSID/MAC | — |
| `netwatch alias set-router <mac-or-ip> <name>` | Assign a friendly name to a router MAC or IP | — |
| `netwatch alias remove <mac-or-ip>` | Remove an existing AP or router name | — |
| `netwatch diagnose` | Open endpoint diagnostic UI | `--help` lists nested commands |
| `netwatch doctor` | Check OS capabilities, routes, and probe support | `--json` |
| `netwatch interfaces` | List network interfaces and default route | `--json` |
| `netwatch version` | Print build version and metadata | `--json` |
| `netwatch completion [bash\|zsh\|fish]` | Generate shell completion scripts | — |

---

## Endpoint Diagnostics

Use `netwatch diagnose --help` for the nested commands. This mode has separate local storage and supports:

- `trace <url>`, `network <url>`, `cert <https-url>`, `survey --profile <profile.json>`, `profile run <profile.json>`
- `sessions list`, `export <id>`, `compare <id-a> <id-b>`
- `demo` (offline synthetic data), `doctor`, and `version`

Settings and records are stored separately from the NetWatch monitoring database. The main menu will not enter Diagnose while screen-sharing privacy is enabled: this mode does not provide the same live masking. The NetWatch flags `--config`, `--db`, `--privacy`, `--raw-identifiers`, and `--upnp` are not accepted by Diagnose. Use only authorised targets.

---

## Global Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--config <path>` | OS config dir | Custom TOML configuration path |
| `--db <path>` | OS data dir | Custom SQLite database path |
| `--theme <name>` | `minimal` | Visual theme: `minimal`, `cyberpunk`, `light`, `mono`, or `custom` |
| `--privacy` | `false` | Mask network names, MACs, and IPs on screen |
| `--raw-identifiers` | `false` | Opt in to store and export real SSIDs, BSSIDs, MACs, and IPs |
| `--upnp` | `false` | Enable opt-in read-only UPnP gateway identification |
| `--no-color` | `false` | Disable ANSI color output (also honors `NO_COLOR`) |
| `--ascii` | `false` | Use plain ASCII box borders and chart glyphs |

---

## Configuration & Storage Paths

NetWatch stores user configuration and SQLite history locally with strict permissions (`0700` directories, `0600` files):

- **Linux**: `~/.config/netwatch/config.toml` and `~/.local/share/netwatch/netwatch.db`
- **macOS**: `~/Library/Application Support/NetWatch/config.toml` and `~/Library/Application Support/NetWatch/netwatch.db`

See [Privacy & Security](privacy-and-security.md) for pseudonymization guarantees before storage.

---

## Interactive TUI Keyboard Shortcuts

### Network Check (`1`)

- `1`–`4`: Switch tab (`Overview`, `DNS & Ports`, `Certificates`, `Proxy & Portal`)
- `Up` / `Down`, `PgUp` / `PgDn`: Scroll findings cleanly
- `R`: Re-run check
- `S`: Toggle privacy masking
- `E`: Export check report to Markdown
- `Esc` / `Q`: Return to Main Menu

### Live Monitor & Survey (`2`)

- `M`: Mark or rename current room / location
- `R`: Start or stop SQLite recording
- `P`: Pause or resume display
- `I`: Network & Hardware Details modal
- `D`: Signal Quality & Location Stats modal
- `A`: Device Names manager (`AP` / `Router` aliases)
- `S`: Toggle Screen-Sharing Privacy mode
- `E`: Export live snapshot (`Markdown`, `CSV`, `JSON`, or `Bundle`)
- `Left` / `Right`: Switch active chart (`RSSI` / `External RTT` / `Gateway RTT` / `Loss`)
- `Tab`: Focus Events scroll panel
- `?`: Help overlay
- `Esc` / `Q`: Return to Main Menu

### Session Replay (`replay` / `4`)

- `Space`: Play or pause timeline
- `Left` / `Right`: Step sample-by-sample
- `+` / `-`: Change speed (`0.5x`, `1x`, `2x`, `5x`, `10x`)
- `[` / `]`: Jump to previous/next event
- `F`: Filter replay to a location marker
- `I`, `D`, `E`, `?`: Details, Stats, Export, Help
- `Esc` / `Q`: Return to menu / exit
