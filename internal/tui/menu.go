package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/privacy"
	"github.com/Jamels/netwatch/internal/theme"
)

// MenuAction identifies the workflow selected from the persistent main menu.
type MenuAction int

const (
	MenuActionNone MenuAction = iota
	MenuActionTransparency
	MenuActionPolicies
	MenuActionSurvey
	MenuActionMonitor
	MenuActionDemo
	MenuActionAliases
	MenuActionSessions
	MenuActionDoctor
	MenuActionExit
)

// MenuPreview holds a lightweight, non-blocking snapshot of the current connection and store counts.
type MenuPreview struct {
	Ready         bool
	Interface     string
	InterfaceType string
	SSID          string
	Security      string
	GatewayIP     string
	RouterVendor  string
	RouterAlias   string
	Connectivity  network.ConnectivityStatus
	SessionCount  int
	AliasCount    int
}

type menuPreviewMsg MenuPreview

type menuEntry struct {
	Num    string
	Action MenuAction
	Title  string
	Desc   string
}

var mainMenuEntries = []menuEntry{
	{Num: "1", Action: MenuActionTransparency, Title: "Network Transparency Audit", Desc: "DNS filtering, protocol restrictions, TLS, proxy & captive check"},
	{Num: "2", Action: MenuActionPolicies, Title: "Policy History & Compare", Desc: "Track policy changes over time & compare authorized networks"},
	{Num: "3", Action: MenuActionSurvey, Title: "Start Building Survey", Desc: "Supporting Wi-Fi RF, AP/router ID, latency & room markers [M]"},
	{Num: "4", Action: MenuActionMonitor, Title: "Live Monitor Dashboard", Desc: "Real-time connection, RF, gateway & latency telemetry [R]"},
	{Num: "5", Action: MenuActionDemo, Title: "Run Synthetic Demo", Desc: "Guided multi-room walkthrough preview [SYNTHETIC DEMO]"},
	{Num: "6", Action: MenuActionAliases, Title: "Manage AP & Router Aliases", Desc: "View, assign, edit, and remove friendly device names"},
	{Num: "7", Action: MenuActionSessions, Title: "Browse & Replay Sessions", Desc: "Inspect recorded SQLite surveys and step through timelines"},
	{Num: "8", Action: MenuActionDoctor, Title: "System Doctor & Capabilities", Desc: "Read-only OS, CoreWLAN/nl80211, OUI DB, UPnP & probe checks"},
	{Num: "0", Action: MenuActionExit, Title: "Exit NetWatch", Desc: "Quit to terminal shell"},
}

// MenuOptions configures the persistent guided main menu.
type MenuOptions struct {
	Theme       *theme.Theme
	Version     string
	PrivacyMode bool
	UPnPEnabled bool
	RawStored   bool
	StatusNote  string
	LoadPreview func(context.Context) MenuPreview
	InitWidth   int
	InitHeight  int
}

// MenuModel implements the persistent, guided numbered main menu for NetWatch.
type MenuModel struct {
	th          *theme.Theme
	versionStr  string
	privacyMode bool
	upnpEnabled bool
	rawStored   bool
	statusNote  string
	loadPreview func(context.Context) MenuPreview
	preview     MenuPreview
	pseudo      *privacy.Pseudonymizer

	cursor   int
	action   MenuAction
	showHelp bool
	width    int
	height   int
}

func NewMenuModel(opts MenuOptions) *MenuModel {
	w, h := opts.InitWidth, opts.InitHeight
	if w <= 0 {
		w = 100
	}
	if h <= 0 {
		h = 30
	}
	return &MenuModel{
		th:          opts.Theme,
		versionStr:  opts.Version,
		privacyMode: opts.PrivacyMode,
		upnpEnabled: opts.UPnPEnabled,
		rawStored:   opts.RawStored,
		statusNote:  opts.StatusNote,
		loadPreview: opts.LoadPreview,
		pseudo:      privacy.NewPseudonymizer(false),
		width:       w,
		height:      h,
	}
}

func (m *MenuModel) Init() tea.Cmd {
	if m.loadPreview == nil {
		return nil
	}
	fn := m.loadPreview
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
		defer cancel()
		return menuPreviewMsg(fn(ctx))
	}
}

func (m *MenuModel) Result() MenuAction  { return m.action }
func (m *MenuModel) PrivacyMode() bool   { return m.privacyMode }
func (m *MenuModel) UPnPEnabled() bool   { return m.upnpEnabled }

func (m *MenuModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		return m, nil

	case menuPreviewMsg:
		m.preview = MenuPreview(msg)
		return m, nil

	case tea.KeyPressMsg:
		key := msg.String()
		if key == "ctrl+c" {
			m.action = MenuActionExit
			return m, tea.Quit
		}
		if m.showHelp {
			switch key {
			case "esc", "?", "q", "enter":
				m.showHelp = false
			}
			return m, nil
		}

		switch key {
		case "up", "k":
			m.cursor = (m.cursor - 1 + len(mainMenuEntries)) % len(mainMenuEntries)
			return m, nil
		case "down", "j":
			m.cursor = (m.cursor + 1) % len(mainMenuEntries)
			return m, nil
		case "enter", "space":
			m.action = mainMenuEntries[m.cursor].Action
			return m, tea.Quit
		case "1", "2", "3", "4", "5", "6", "7", "8", "0":
			for _, e := range mainMenuEntries {
				if e.Num == key {
					m.action = e.Action
					return m, tea.Quit
				}
			}
		case "q", "esc":
			m.action = MenuActionExit
			return m, tea.Quit
		case "s":
			m.privacyMode = !m.privacyMode
			if m.privacyMode {
				m.statusNote = "Screen-sharing privacy ON (live preview masked)"
			} else {
				m.statusNote = "Screen-sharing privacy OFF (recordings still redacted)"
			}
			return m, nil
		case "u":
			m.upnpEnabled = !m.upnpEnabled
			if m.upnpEnabled {
				m.statusNote = "Opt-in UPnP IGD router discovery enabled"
			} else {
				m.statusNote = "Opt-in UPnP IGD router discovery disabled"
			}
			return m, nil
		case "?":
			m.showHelp = true
			return m, nil
		}
	}
	return m, nil
}

func (m *MenuModel) View() tea.View {
	rendered := renderMenuView(m)
	v := tea.NewView(rendered)
	v.AltScreen = true
	v.WindowTitle = "NetWatch — Main Menu"
	return v
}

func renderMenuView(m *MenuModel) string {
	th := m.th
	w, h := m.width, m.height
	if w <= 0 || h <= 0 {
		return ""
	}
	if w < 64 || h < 18 {
		msg := fmt.Sprintf("NETWATCH\nTerminal too small (%dx%d).\nResize to at least 80x24.", w, h)
		box := th.Styles.ModalBox.Width(minInt(w-2, 42)).Render(msg)
		return ClampFrame(lipgloss.Place(w, h, lipgloss.Center, lipgloss.Center, box), w, h, th)
	}

	sep := th.Styles.ValueMuted.Render(strings.Repeat(th.Glyphs.Separator, w))

	// Header
	ver := m.versionStr
	if ver == "" {
		ver = "dev"
	}
	left1 := th.Styles.Wordmark.Render("NETWATCH") + "  " + th.Styles.ValueMuted.Render("Know your network.") + "  " + th.Styles.Header.Render(ver)
	var badges []string
	if m.privacyMode {
		badges = append(badges, th.Styles.Warning.Render("[PRIVACY]"))
	}
	if m.upnpEnabled {
		badges = append(badges, th.Styles.Secondary.Render("[UPNP]"))
	}
	if m.rawStored {
		badges = append(badges, th.Styles.Critical.Render("[RAW-DB]"))
	}
	right1 := strings.Join(badges, " ")
	if right1 == "" {
		right1 = th.Styles.Healthy.Render("[RECORDINGS REDACTED]")
	}
	line1 := joinLeftRight(left1, right1, w)

	// Connection preview bar
	connCard := renderMenuPreviewCard(m, w)

	// Guided numbered menu panel
	menuW := minInt(114, w)
	innerW := maxInt(30, menuW-4)
	var rows []string
	rows = append(rows, th.Styles.SectionTitle.Render("SELECT WORKFLOW"))
	rows = append(rows, "")
	for i, e := range mainMenuEntries {
		if e.Action == MenuActionExit && i > 0 {
			rows = append(rows, "")
		}
		cursor := "  "
		numStyle := th.Styles.KeyCap
		titleStyle := th.Styles.ValuePrimary
		descStyle := th.Styles.ValueMuted
		if i == m.cursor {
			cursor = "> "
			numStyle = th.Styles.Secondary
			titleStyle = th.Styles.Secondary
		}
		numTag := numStyle.Render("[" + e.Num + "]")
		titleTxt := titleStyle.Render(fmt.Sprintf("%-27s", e.Title))
		descMax := maxInt(10, innerW-36)
		descTxt := descStyle.Render(TruncateCell(e.Desc, descMax))
		line := cursor + numTag + " " + titleTxt + " " + descTxt
		rows = append(rows, TruncateStyled(line, innerW))
	}

	menuBox := th.Styles.PanelFocused.Width(menuW).Render(strings.Join(rows, "\n"))
	if w > menuW+2 {
		menuBox = lipgloss.PlaceHorizontal(w, lipgloss.Center, menuBox)
	}

	// Footer
	footerKeys := th.Styles.KeyCap.Render("[1-8]") + th.Styles.KeyDesc.Render("Launch ") +
		th.Styles.KeyCap.Render("[S]") + th.Styles.KeyDesc.Render("Privacy ") +
		th.Styles.KeyCap.Render("[U]") + th.Styles.KeyDesc.Render("UPnP ") +
		th.Styles.KeyCap.Render("[?]") + th.Styles.KeyDesc.Render("Help ") +
		th.Styles.KeyCap.Render("[0/Q]") + th.Styles.KeyDesc.Render("Exit")
	rightFoot := ""
	if m.statusNote != "" {
		rightFoot = th.Styles.Accent.Render(TruncateCell(m.statusNote, maxInt(12, w/3)))
	}
	footer := sep + "\n" + joinLeftRight(footerKeys, rightFoot, w)

	bodyParts := []string{line1, connCard, menuBox}
	content := strings.Join(bodyParts, "\n")
	usedH := lipgloss.Height(content) + lipgloss.Height(footer) + 1
	if h > usedH {
		content += strings.Repeat("\n", h-usedH)
	}
	full := content + "\n" + footer

	if m.showHelp {
		bindings := []HelpBinding{
			{Key: "1 .. 8", Desc: "Launch numbered workflow immediately"},
			{Key: "Up/Down / Enter", Desc: "Move selection and launch"},
			{Key: "S", Desc: "Toggle Screen-Sharing Privacy Mode"},
			{Key: "U", Desc: "Toggle opt-in read-only UPnP router discovery"},
			{Key: "0 / Q / Esc", Desc: "Exit NetWatch"},
		}
		modal := renderHelpModal(bindings, "MAIN MENU SHORTCUTS", w, th)
		full = renderModalOverlay(full, modal, w, h)
	}
	return ClampFrame(full, w, h, th)
}

func renderMenuPreviewCard(m *MenuModel, width int) string {
	th := m.th
	innerW := maxInt(28, width-4)
	p := m.preview
	if !p.Ready {
		body := joinLeftRight(
			th.Styles.SectionTitle.Render("CURRENT NETWORK"),
			th.Styles.ValueMuted.Render("Checking interface & gateway..."),
			innerW,
		)
		return th.Styles.Panel.Width(width).Render(body)
	}

	iface := p.Interface
	if iface == "" {
		iface = "-"
	}
	netPart := "WIRED " + iface
	if p.SSID != "" {
		ssid := p.SSID
		if m.privacyMode {
			ssid = m.pseudo.SSID(ssid)
		}
		netPart = "SSID " + ssid
		if p.Security != "" && p.Security != "Unknown" {
			netPart += " [" + p.Security + "]"
		}
	}

	gw := p.GatewayIP
	if gw == "" {
		gw = "Unknown"
	} else if m.privacyMode {
		gw = m.pseudo.GatewayIP(gw)
	}
	routerPart := gw
	if !m.privacyMode && p.RouterAlias != "" {
		routerPart = p.RouterAlias + " (" + gw + ")"
	} else if p.RouterVendor != "" && p.RouterVendor != "Unknown" {
		routerPart = p.RouterVendor + " (" + gw + ")"
	}

	connBadge := formatConnBadge(strings.ToUpper(string(p.Connectivity)), th)
	metaRight := th.Styles.ValueMuted.Render(fmt.Sprintf("Sessions:%d  Aliases:%d", p.SessionCount, p.AliasCount)) + "  " + connBadge

	line1 := joinLeftRight(
		th.Styles.SectionTitle.Render("CURRENT NETWORK")+"  "+th.Styles.ValuePrimary.Render(TruncateCell(netPart, maxInt(14, innerW/2))),
		metaRight,
		innerW,
	)
	line2 := TruncateStyled(
		th.Styles.Label.Render("ROUTER ")+th.Styles.Secondary.Render(TruncateCell(routerPart, maxInt(14, innerW-28)))+
			th.Styles.ValueMuted.Render(dotSep(th)+"IF "+iface),
		innerW,
	)
	return th.Styles.Panel.Width(width).Render(line1 + "\n" + line2)
}
