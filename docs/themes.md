# Themes and Terminal Compatibility

NetWatch centralizes all visual styling in `internal/theme`.

## Default Cyberpunk Design Tokens

| Role | Hex | Usage |
|---|---|---|
| Background | `#090D12` | Primary canvas & SVG plot background |
| Secondary surface | `#111820` | Modal overlays & SVG inner chart area |
| Borders | `#263440` | Thin angular panel rules |
| Primary accent | `#00E5FF` | Wordmark, active telemetry plots & sparklines |
| Secondary accent | `#FFCC00` | Focused panel border, location marker, key caps |
| Healthy | `#39FF88` | Good RF signal, `[ONLINE]`, `0%` packet loss |
| Warning | `#FFB020` | Fair signal, weak-signal threshold, `WARN` events |
| Critical | `#FF4057` | Weak signal, packet loss, `[OFFLINE]`, `CRIT` events |
| Foreground | `#E2E8F0` | Primary measurements & text |
| Muted foreground | `#94A3B8` | Labels, timestamps, axis ticks |

## Built-in Themes

- `cyberpunk` (default)
- `minimal` (restrained cool slate)
- `light` (high-contrast daylight terminal)
- `mono` (achromatic / monochrome terminals)

## Accessibility & Compatibility

- **Never color-only**: Every metric status and event renders explicit labels (`GOOD`/`FAIR`/`WEAK`, `[ONLINE]`/`[OFFLINE]`, `INIT`/`INFO`/`ROAM`/`WARN`/`CRIT`).
- **Color Downsampling**: Automatically adapts across TrueColor (24-bit), ANSI 256, ANSI 16, and plain text via `colorprofile.Detect`.
- **No-Color Mode**: `--no-color`, `NO_COLOR=1`, or `TERM=dumb` strips all ANSI escape sequences.
- **ASCII Mode**: `--ascii` replaces Unicode box borders, block bars, and sparklines with pure 7-bit ASCII (`+-+|`, `#-`, `._-=+*#%`).
- **No Nerd Fonts Required**: Uses strictly standard Unicode box-drawing/block characters or ASCII.

## Custom User Themes (TOML)

Define custom themes in `~/.config/netwatch/config.toml` (Linux) or `~/Library/Application Support/NetWatch/config.toml` (macOS):

```toml
[general]
theme = "amber-ops"

[themes.amber-ops]
background = "#0B0A08"
surface = "#16130E"
border = "#3D3222"
accent = "#FFB020"
secondary = "#00E5FF"
healthy = "#39FF88"
warning = "#FFCC00"
critical = "#FF4057"
foreground = "#F5EFE6"
muted = "#A89B8C"
```
