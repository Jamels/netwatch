# Themes and Terminal Compatibility

NetWatch centralizes all visual styling in `internal/theme`.

## Default Minimal Design Tokens

`minimal` is the default theme, pairing a calm dark-slate canvas with restrained status colors and rounded panel borders (`╭─╮│╰─╯`).

| Role | Hex | Usage |
|---|---|---|
| Background | `#0F141A` | Primary canvas & SVG plot background |
| Secondary surface | `#161D26` | Modal overlays & SVG inner chart area |
| Borders | `#2D3A48` | Clean rounded panel rules |
| Primary accent | `#58A6FF` | Primary action highlight, active plots & sparklines |
| Secondary accent | `#E2B93B` | Secondary series, gateway RTT & location markers |
| Healthy | `#3FB950` | Good RF signal, `Online`, `0%` packet loss |
| Warning | `#D29922` | Fair signal, weak-signal threshold, `WARN` events |
| Critical | `#F85149` | Weak signal, packet loss, `Offline`, `CRIT` events |
| Foreground | `#E6EDF3` | Primary measurements, key caps & primary text |
| Muted foreground | `#8B949E` | Secondary labels, timestamps, axis ticks |

## Built-in Themes

- `minimal` (default — calm dark slate)
- `cyberpunk` (high-energy cyan/amber terminal aesthetic via `--theme cyberpunk`)
- `light` (high-contrast daylight terminal)
- `mono` (achromatic / monochrome terminals)

## Accessibility & Compatibility

- **Never color-only**: Every metric status and event renders explicit text labels (`Good`/`Fair`/`Weak`, `Online`/`Offline`, `Observed`/`Inferred`/`Theoretical`/`Unknown`, `INIT`/`INFO`/`ROAM`/`WARN`/`CRIT`).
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
