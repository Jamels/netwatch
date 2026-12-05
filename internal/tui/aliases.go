package tui

import (
	"fmt"
	"sort"
	"strings"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/Jamels/netwatch/internal/config"
	"github.com/Jamels/netwatch/internal/theme"
)

// AliasRow represents a single AP or Router alias entry in the interactive alias manager.
type AliasRow struct {
	Kind  string // "ap" or "router"
	Key   string
	Alias string
}

type aliasEditStep int

const (
	aliasStepNone aliasEditStep = iota
	aliasStepChooseKind
	aliasStepEnterKey
	aliasStepEnterName
)

// AliasManagerOptions configures the interactive AP & Router Alias Manager screen.
type AliasManagerOptions struct {
	Theme          *theme.Theme
	Aliases        config.AliasesConfig
	DetectedAP     string
	DetectedRouter string
	SaveAlias      func(kind, key, alias string) error
	DeleteAlias    func(key string) error
	InitWidth      int
	InitHeight     int
}

// AliasManagerModel implements full interactive AP and Router alias management (list, add, edit, delete).
type AliasManagerModel struct {
	th             *theme.Theme
	aliases        config.AliasesConfig
	detectedAP     string
	detectedRouter string
	saveFn         func(kind, key, alias string) error
	deleteFn       func(key string) error

	rows        []AliasRow
	cursor      int
	step        aliasEditStep
	editKind    string // "ap" or "router"
	keyInput    textinput.Model
	nameInput   textinput.Model
	errMsg      string
	statusNote  string
	width       int
	height      int
}

func NewAliasManagerModel(opts AliasManagerOptions) *AliasManagerModel {
	w, h := opts.InitWidth, opts.InitHeight
	if w <= 0 {
		w = 100
	}
	if h <= 0 {
		h = 30
	}
	m := &AliasManagerModel{
		th:             opts.Theme,
		aliases:        opts.Aliases.Clone(),
		detectedAP:     strings.TrimSpace(opts.DetectedAP),
		detectedRouter: strings.TrimSpace(opts.DetectedRouter),
		saveFn:         opts.SaveAlias,
		deleteFn:       opts.DeleteAlias,
		keyInput:       newThemedTextInput("MAC (aa:bb:cc:dd:ee:ff) or Router IP (192.0.2.1)", opts.Theme),
		nameInput:      newThemedTextInput("Friendly name (e.g. Office AP or Main Router)", opts.Theme),
		width:          w,
		height:         h,
	}
	m.rebuildRows()
	return m
}

func (m *AliasManagerModel) rebuildRows() {
	m.rows = m.rows[:0]
	apKeys := make([]string, 0, len(m.aliases.AccessPoints))
	for k := range m.aliases.AccessPoints {
		apKeys = append(apKeys, k)
	}
	sort.Strings(apKeys)
	for _, k := range apKeys {
		m.rows = append(m.rows, AliasRow{Kind: "ap", Key: k, Alias: m.aliases.AccessPoints[k]})
	}

	rtKeys := make([]string, 0, len(m.aliases.Routers))
	for k := range m.aliases.Routers {
		rtKeys = append(rtKeys, k)
	}
	sort.Strings(rtKeys)
	for _, k := range rtKeys {
		m.rows = append(m.rows, AliasRow{Kind: "router", Key: k, Alias: m.aliases.Routers[k]})
	}
	if m.cursor >= len(m.rows) {
		m.cursor = maxInt(0, len(m.rows)-1)
	}
}

func (m *AliasManagerModel) Init() tea.Cmd { return nil }

func (m *AliasManagerModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		return m, nil

	case tea.KeyPressMsg:
		key := msg.String()
		if key == "ctrl+c" {
			return m, tea.Quit
		}

		if m.step != aliasStepNone {
			return m.handleEditKey(msg)
		}

		switch key {
		case "q", "esc":
			return m, tea.Quit
		case "up", "k":
			if len(m.rows) > 0 {
				m.cursor = (m.cursor - 1 + len(m.rows)) % len(m.rows)
			}
			return m, nil
		case "down", "j":
			if len(m.rows) > 0 {
				m.cursor = (m.cursor + 1) % len(m.rows)
			}
			return m, nil
		case "n":
			m.step = aliasStepChooseKind
			m.editKind = "ap"
			m.keyInput.Reset()
			m.nameInput.Reset()
			m.errMsg = ""
			return m, nil
		case "a":
			if m.detectedAP != "" {
				m.editKind = "ap"
				m.keyInput.SetValue(m.detectedAP)
				if existing, ok := m.aliases.ResolveAPAlias(m.detectedAP); ok {
					m.nameInput.SetValue(existing)
				} else {
					m.nameInput.Reset()
				}
				m.step = aliasStepEnterName
				m.errMsg = ""
				return m, m.nameInput.Focus()
			}
			if m.detectedRouter != "" {
				m.editKind = "router"
				m.keyInput.SetValue(m.detectedRouter)
				if existing, ok := m.aliases.ResolveRouterAlias(m.detectedRouter, m.detectedRouter); ok {
					m.nameInput.SetValue(existing)
				} else {
					m.nameInput.Reset()
				}
				m.step = aliasStepEnterName
				m.errMsg = ""
				return m, m.nameInput.Focus()
			}
			m.errMsg = "No active AP or Router detected; press [N] to add manually"
			return m, nil
		case "enter", "e":
			if len(m.rows) == 0 {
				return m, nil
			}
			row := m.rows[m.cursor]
			m.editKind = row.Kind
			m.keyInput.SetValue(row.Key)
			m.nameInput.SetValue(row.Alias)
			m.step = aliasStepEnterName
			m.errMsg = ""
			return m, m.nameInput.Focus()
		case "d", "backspace", "delete":
			if len(m.rows) == 0 || m.deleteFn == nil {
				return m, nil
			}
			row := m.rows[m.cursor]
			if err := m.deleteFn(row.Key); err != nil {
				m.errMsg = err.Error()
				return m, nil
			}
			if row.Kind == "ap" {
				delete(m.aliases.AccessPoints, row.Key)
			} else {
				delete(m.aliases.Routers, row.Key)
			}
			m.rebuildRows()
			m.errMsg = ""
			m.statusNote = "Removed alias for " + row.Key
			return m, nil
		}
	}
	return m, nil
}

func (m *AliasManagerModel) handleEditKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	if key == "esc" {
		m.step = aliasStepNone
		m.errMsg = ""
		m.keyInput.Blur()
		m.nameInput.Blur()
		return m, nil
	}

	switch m.step {
	case aliasStepChooseKind:
		switch key {
		case "left", "right", "tab", "shift+tab":
			if m.editKind == "ap" {
				m.editKind = "router"
			} else {
				m.editKind = "ap"
			}
			return m, nil
		case "1":
			m.editKind = "ap"
			m.step = aliasStepEnterKey
			if m.detectedAP != "" {
				m.keyInput.SetValue(m.detectedAP)
			}
			return m, m.keyInput.Focus()
		case "2":
			m.editKind = "router"
			m.step = aliasStepEnterKey
			if m.detectedRouter != "" {
				m.keyInput.SetValue(m.detectedRouter)
			}
			return m, m.keyInput.Focus()
		case "enter":
			m.step = aliasStepEnterKey
			if m.editKind == "ap" && m.detectedAP != "" {
				m.keyInput.SetValue(m.detectedAP)
			} else if m.editKind == "router" && m.detectedRouter != "" {
				m.keyInput.SetValue(m.detectedRouter)
			}
			return m, m.keyInput.Focus()
		}
		return m, nil

	case aliasStepEnterKey:
		if key == "enter" {
			k := strings.TrimSpace(m.keyInput.Value())
			if k == "" {
				m.errMsg = "device MAC or IP cannot be empty"
				return m, nil
			}
			m.errMsg = ""
			m.keyInput.Blur()
			m.step = aliasStepEnterName
			return m, m.nameInput.Focus()
		}
		var cmd tea.Cmd
		m.keyInput, cmd = m.keyInput.Update(msg)
		return m, cmd

	case aliasStepEnterName:
		if key == "enter" {
			targetKey := strings.TrimSpace(m.keyInput.Value())
			alias := strings.TrimSpace(m.nameInput.Value())
			if alias == "" {
				m.errMsg = "alias name cannot be empty"
				return m, nil
			}
			if m.saveFn == nil {
				m.errMsg = "alias saving unavailable"
				return m, nil
			}
			if err := m.saveFn(m.editKind, targetKey, alias); err != nil {
				m.errMsg = err.Error()
				return m, nil
			}
			if m.editKind == "ap" {
				if m.aliases.AccessPoints == nil {
					m.aliases.AccessPoints = map[string]string{}
				}
				m.aliases.AccessPoints[strings.ToLower(targetKey)] = alias
			} else {
				if m.aliases.Routers == nil {
					m.aliases.Routers = map[string]string{}
				}
				m.aliases.Routers[strings.ToLower(targetKey)] = alias
			}
			m.rebuildRows()
			m.step = aliasStepNone
			m.errMsg = ""
			m.nameInput.Blur()
			m.statusNote = fmt.Sprintf("Saved %s alias: %s -> %s", m.editKind, targetKey, alias)
			return m, nil
		}
		var cmd tea.Cmd
		m.nameInput, cmd = m.nameInput.Update(msg)
		return m, cmd
	}
	return m, nil
}

func (m *AliasManagerModel) View() tea.View {
	th := m.th
	w, h := m.width, m.height
	if w <= 0 || h <= 0 {
		return tea.NewView("")
	}
	if w < 64 || h < 18 {
		msg := fmt.Sprintf("NETWATCH ALIASES\nTerminal too small (%dx%d).", w, h)
		return tea.NewView(ClampFrame(lipgloss.Place(w, h, lipgloss.Center, lipgloss.Center, th.Styles.ModalBox.Width(minInt(w-2, 42)).Render(msg)), w, h, th))
	}

	sep := th.Styles.ValueMuted.Render(strings.Repeat(th.Glyphs.Separator, w))
	head := joinLeftRight(
		th.Styles.Wordmark.Render("NETWATCH")+"  "+th.Styles.HeaderMode.Render("ALIAS MANAGER"),
		th.Styles.ValueMuted.Render("Stored locally (0600); hidden in redacted exports"),
		w,
	)

	var detParts []string
	if m.detectedAP != "" {
		detParts = append(detParts, "Detected AP: "+m.detectedAP)
	}
	if m.detectedRouter != "" {
		detParts = append(detParts, "Detected Router: "+m.detectedRouter)
	}
	detLine := th.Styles.ValueMuted.Render("No active AP/Router detected on host.")
	if len(detParts) > 0 {
		detLine = th.Styles.Secondary.Render(TruncateCell(strings.Join(detParts, dotSep(th)), w))
	}

	innerW := maxInt(30, w-4)
	var listLines []string
	listLines = append(listLines, th.Styles.SectionTitle.Render(fmt.Sprintf("CONFIGURED AP & ROUTER ALIASES (%d)", len(m.rows))))
	listLines = append(listLines, "")
	if len(m.rows) == 0 {
		listLines = append(listLines, th.Styles.ValueMuted.Render("No aliases configured yet. Press [N] to add one or [A] for detected device."))
	} else {
		listLines = append(listLines, th.Styles.Label.Render(fmt.Sprintf("  %-8s %-22s %s", "TYPE", "IDENTIFIER (MAC / IP)", "FRIENDLY ALIAS")))
		maxRows := maxInt(4, h-12)
		start := 0
		if m.cursor >= maxRows {
			start = m.cursor - maxRows + 1
		}
		for i := start; i < len(m.rows) && i < start+maxRows; i++ {
			r := m.rows[i]
			prefix := "  "
			style := th.Styles.ValuePrimary
			if i == m.cursor {
				prefix = "> "
				style = th.Styles.Secondary
			}
			rowStr := fmt.Sprintf("%-8s %-22s %s", strings.ToUpper(r.Kind), TruncateCell(r.Key, 22), TruncateCell(r.Alias, maxInt(10, innerW-36)))
			listLines = append(listLines, TruncateStyled(style.Render(prefix+rowStr), innerW))
		}
	}
	panel := th.Styles.PanelFocused.Width(w).Render(strings.Join(listLines, "\n"))

	footerKeys := th.Styles.KeyCap.Render("[N]") + th.Styles.KeyDesc.Render("New ") +
		th.Styles.KeyCap.Render("[A]") + th.Styles.KeyDesc.Render("Detected ") +
		th.Styles.KeyCap.Render("[Enter]") + th.Styles.KeyDesc.Render("Edit ") +
		th.Styles.KeyCap.Render("[D]") + th.Styles.KeyDesc.Render("Delete ") +
		th.Styles.KeyCap.Render("[Esc/Q]") + th.Styles.KeyDesc.Render("Menu")
	rightFoot := ""
	if m.errMsg != "" {
		rightFoot = th.Styles.Critical.Render(TruncateCell(m.errMsg, maxInt(12, w/3)))
	} else if m.statusNote != "" {
		rightFoot = th.Styles.Accent.Render(TruncateCell(m.statusNote, maxInt(12, w/3)))
	}
	footer := sep + "\n" + joinLeftRight(footerKeys, rightFoot, w)

	body := strings.Join([]string{head, detLine, panel}, "\n")
	usedH := lipgloss.Height(body) + lipgloss.Height(footer) + 1
	if h > usedH {
		body += strings.Repeat("\n", h-usedH)
	}
	full := body + "\n" + footer

	if m.step != aliasStepNone {
		boxW := minInt(66, maxInt(42, w-6))
		bInner := boxW - 6
		var mb strings.Builder
		mb.WriteString(th.Styles.Wordmark.Render("CONFIGURE DEVICE ALIAS") + "\n\n")
		if m.step == aliasStepChooseKind {
			mb.WriteString(th.Styles.SectionTitle.Render("SELECT DEVICE TYPE (Left/Right or 1/2):") + "\n\n")
			apTag := th.Styles.ValueMuted.Render(" [1] Access Point (BSSID) ")
			rtTag := th.Styles.ValueMuted.Render(" [2] Router / Gateway ")
			if m.editKind == "ap" {
				apTag = th.Styles.Secondary.Render("[1] ACCESS POINT (BSSID)")
			} else {
				rtTag = th.Styles.Secondary.Render("[2] ROUTER / GATEWAY")
			}
			mb.WriteString(apTag + "  " + rtTag + "\n\n")
			mb.WriteString(th.Styles.KeyCap.Render("[Enter]") + " " + th.Styles.KeyDesc.Render("Next") + "  " + th.Styles.KeyCap.Render("[Esc]") + " " + th.Styles.KeyDesc.Render("Cancel"))
		} else if m.step == aliasStepEnterKey {
			m.keyInput.SetWidth(maxInt(20, bInner-4))
			mb.WriteString(th.Styles.Label.Render("TYPE: ") + th.Styles.Secondary.Render(strings.ToUpper(m.editKind)) + "\n\n")
			mb.WriteString(th.Styles.SectionTitle.Render("DEVICE MAC OR GATEWAY IP:") + "\n")
			mb.WriteString(m.keyInput.View() + "\n")
			if m.errMsg != "" {
				mb.WriteString("\n" + th.Styles.Critical.Render("ERROR: "+TruncateCell(m.errMsg, bInner)) + "\n")
			}
			mb.WriteString("\n" + th.Styles.KeyCap.Render("[Enter]") + " " + th.Styles.KeyDesc.Render("Next") + "  " + th.Styles.KeyCap.Render("[Esc]") + " " + th.Styles.KeyDesc.Render("Cancel"))
		} else {
			m.nameInput.SetWidth(maxInt(20, bInner-4))
			mb.WriteString(th.Styles.Label.Render("TARGET: ") + th.Styles.ValuePrimary.Render(strings.ToUpper(m.editKind)+" "+TruncateCell(m.keyInput.Value(), maxInt(10, bInner-16))) + "\n\n")
			mb.WriteString(th.Styles.SectionTitle.Render("FRIENDLY NAME:") + "\n")
			mb.WriteString(m.nameInput.View() + "\n")
			if m.errMsg != "" {
				mb.WriteString("\n" + th.Styles.Critical.Render("ERROR: "+TruncateCell(m.errMsg, bInner)) + "\n")
			}
			mb.WriteString("\n" + th.Styles.KeyCap.Render("[Enter]") + " " + th.Styles.KeyDesc.Render("Save") + "  " + th.Styles.KeyCap.Render("[Esc]") + " " + th.Styles.KeyDesc.Render("Cancel"))
		}
		full = renderModalOverlay(full, th.Styles.ModalBox.Width(boxW).Render(mb.String()), w, h)
	}

	v := tea.NewView(ClampFrame(full, w, h, th))
	v.AltScreen = true
	v.WindowTitle = "NetWatch — Alias Manager"
	return v
}
