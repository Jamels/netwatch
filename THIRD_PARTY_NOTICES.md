# Third-Party Notices & Licensing

NetWatch itself is licensed under the MIT License (see [`LICENSE`](LICENSE)).

## 1. Embedded IEEE OUI (MA-L) Hardware Vendor Database

- **Files:** `internal/oui/oui.tsv.gz`, `internal/oui/gen_oui.go`, `internal/oui/oui.go`
- **Source:** IEEE Registration Authority — MAC Address Block Large (MA-L / OUI) public registry (`https://standards-oui.ieee.org/oui/oui.csv`, with pinned mirror fallback `https://raw.githubusercontent.com/endobit/oui/v0.7.0/oui.csv`).
- **Dataset Scope:** 40,633 24-bit OUI prefix-to-organization mappings compiled into a compressed read-only lookup table (`oui.tsv.gz`, ~383 KB).
- **Redistribution & Usage Notes:**
  - IEEE Standards Association publishes the MA-L assignment registry as public reference data so network diagnostics tools and operating systems can resolve 24-bit hardware organizationally unique identifiers (OUIs) offline.
  - NetWatch only extracts the 6-hex-character assignment prefix and the organization name; street addresses and private registration details are stripped at generation time (`gen_oui.go`).
  - NetWatch never infers or fabricates device models from OUI prefixes, and flags locally administered (LAA) or multicast MAC addresses as `Unknown`.
  - Users and downstream packagers redistributing NetWatch binaries or source archives should retain this notice alongside `LICENSE`.

## 2. Go Module Dependencies

NetWatch's Go dependencies (verified with `govulncheck ./...` — zero known vulnerabilities):

| Module | License | Purpose |
|---|---|---|
| `charm.land/bubbletea/v2` | MIT | Elm-architecture terminal UI runtime |
| `charm.land/lipgloss/v2` | MIT | Terminal layout, borders, and styling |
| `charm.land/bubbles/v2` | MIT | Text inputs and scrollable viewports |
| `github.com/charmbracelet/colorprofile` | MIT | Terminal color capability & `NO_COLOR` detection |
| `github.com/charmbracelet/x/ansi` | MIT | ANSI-aware cell width & truncation |
| `github.com/charmbracelet/x/term` | MIT | Terminal size / TTY helpers |
| `github.com/spf13/cobra` | Apache-2.0 | CLI command parsing & shell completions |
| `github.com/pelletier/go-toml/v2` | MIT | TOML configuration parsing & marshaling |
| `github.com/mdlayher/wifi` | MIT | Linux `nl80211` generic netlink Wi-Fi telemetry |
| `golang.org/x/net` | BSD-3-Clause | ICMP & BSD routing socket (`route`) support |
| `golang.org/x/sys` | BSD-3-Clause | OS system call wrappers |
| `modernc.org/sqlite` | BSD-3-Clause | Pure-Go SQLite WAL storage engine |
