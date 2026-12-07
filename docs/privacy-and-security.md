# Privacy and Security Architecture

NetWatch is built to be **local-first** and **privacy-conscious by default**. There are no accounts, no telemetry, no analytics, and no automatic cloud connections.

## Live Display vs. Recording Privacy

NetWatch separates what you see locally on screen from what gets persisted or exported:

- **Live Dashboard (Default)**: Displays your real local SSID, AP BSSID/OUI vendor, gateway IP/MAC, router manufacturer/model, and manual aliases in memory so you can immediately identify your own equipment.
- **Screen-Sharing Privacy Mode (`--privacy` / `general.live_privacy = true` / live `S` toggle)**: Replaces all live identifiers and aliases on screen with session pseudonyms and renders `[PRIVACY]` in the dashboard header without altering stored behavior.
- **Recordings, Exports & Diagnostics (Default Redacted)**: Stored SQLite sessions, Markdown/CSV/JSON exports, `netwatch doctor`, and `netwatch interfaces` continue to pseudonymize every sensitive identifier **in memory inside the sampling engine before SQLite persistence, ring history, or report generation**, and suppress manual `ap_alias` / `router_alias` labels unless `--raw-identifiers` (`general.raw_identifiers = true`) is explicitly configured.

| Identifier | Default Pseudonym (Storage / Export / `--privacy`) | Scope |
|---|---|---|
| BSSID (AP MAC) | `AP-01`, `AP-02`, ... | Per-session deterministic |
| SSID (Network Name) | `NET-01`, `NET-02`, ... | Per-session deterministic |
| Interface & Gateway MAC | `MAC-01`, `MAC-02`, ... | Per-session deterministic |
| Gateway IP | `GW-01`, `GW-02`, ... | Per-session deterministic |
| Local / Private IP | `LOCAL-IP-01`, ... | Per-session deterministic |
| Public IP (if enabled) | `PUB-IP-01`, ... | Per-session deterministic |
| Hostname | `HOST-01`, ... | Per-session deterministic |

### Important Caveats

1. **Cross-Session Pseudonym Scope**: `AP-01` in Session A and `AP-01` in Session B are numbered in first-seen order within each session; they do **not** guarantee the same physical access point unless `--raw-identifiers` was enabled during both recordings.
2. **User-Entered Location Labels**: Manual labels (`Office`, `Kitchen`, `4th Floor Lab`) are stored verbatim so your room summaries remain meaningful. Avoid entering sensitive names or street addresses into location markers if sharing reports publicly.
3. **Transient Live Event Messages**: In-memory live roam/network/gateway event banners (`LiveMessage`, `json:"-"`) are stripped before SQLite storage, ring history retention, or report export.

## File Permissions & Input Sanitization

- Configuration directory (`~/.config/netwatch` or `~/Library/Application Support/NetWatch`) and SQLite data directories are created with `0700` permissions.
- SQLite databases, TOML configs (including `[aliases]`), exported Markdown/CSV/JSON files, and bundle artifacts are written with `0600` (owner read/write only) permissions.
- All external or untrusted strings (including SSIDs, UPnP device XML strings, and aliases) pass through:
  - `privacy.SanitizeTerminal` (strips ANSI CSI/OSC/ESC sequences, C0/C1 controls, and Unicode bidi overrides)
  - `privacy.SanitizeMarkdown` (escapes Markdown table/link/HTML tokens and prevents multiline heading injection)
  - `privacy.SanitizeCSVCell` (mitigates spreadsheet formula injection on `=`, `+`, `@`, non-numeric `-`)
  - `privacy.SanitizeFilename` & `privacy.ValidateOutputPath` (strips `..` path traversal and enforces `--force` overwrite protection)

## Outbound Network Probes Inventory

NetWatch never captures application traffic, never performs port scans, and never sends traffic to undocumented endpoints:

| Probe | Default Target | Default Interval | Opt-out / Control |
|---|---|---|---|
| Gateway RTT (ICMP / `ping`) | Discovered OS default gateway IP | `1s` (`sampling.interval`) | `--gateway` or `--probe-mode` |
| External RTT (ICMP / `ping`) | `1.1.1.1` | `1s` (`sampling.interval`) | `--target` or `probes.disable_external_probe = true` |
| DNS Latency | `example.com` | `5s` (`sampling.dns_interval`) | `--dns-target` or `probes.disable_dns_probe = true` |
| Nearby AP Scan | Local Wi-Fi interface | Disabled by default (`15s` if enabled) | Opt-in via `--scan-nearby` |
| UPnP IGD Discovery | Local gateway (`239.255.255.250:1900` SSDP + gateway-IP-matched XML, `64 KiB` cap, no redirects) | Disabled by default (`60s` / on gateway change if enabled) | Opt-in via `--upnp` or `probes.upnp_discovery_enabled = true` |
| Public IP Check | `https://api.ipify.org` | Disabled by default (`60s` if enabled) | Opt-in via `--public-ip` / `probes.public_ip_endpoint` |
| Local Throughput (`iperf3`) | None | Disabled by default | Opt-in on demand via `survey --iperf-server <host>` |
| Transparency DNS Audit | `example.com`, `one.one.one.one` | On demand (`netwatch audit` / Network Check `1`) | `[transparency].approved_dns_domains` |
| Transparency Protocol Reachability | `example.com:80`, `example.com:443`, `1.1.1.1:853`, `github.com:22` | On demand (`netwatch audit` / Network Check `1`) | `[transparency].approved_protocols` |
| Transparency TLS Inspection | `example.com:443`, `one.one.one.one:443` | On demand (`netwatch audit` / Network Check `1`) | `[transparency].approved_tls_targets` |
| Transparency Captive / HTTP Check | `http://connectivitycheck.gstatic.com/generate_204` (no-redirect, 64 KiB cap) | On demand (`netwatch audit` / Network Check `1`) | `[transparency].approved_http_check_url` |

### Transparency Audit Privacy & Epistemic Boundaries

- **Pre-Storage Sanitization**: `transparency.SanitizeAuditReport` runs before any `policy_audits` SQLite row or policy comparison export is written, replacing `NetworkLabel` (`NET-xx`), `GatewayIP` (`GW-xx`), and proxy environment variable values unless `--raw-identifiers` is explicitly enabled.
- **No Circumvention & No Packet Capture**: NetWatch never bypasses network controls, never captures other users' traffic, and tags every transparency finding as `observed`, `inferred`, `theoretical`, or `unknown` without claiming active operator logging merely from technical capability.

