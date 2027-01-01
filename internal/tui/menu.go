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
	MenuActionDiagnose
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
	AuditCount    int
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
	{Num: "1", Action: MenuActionTransparency, Title: "Network Check", Desc: "Check DNS filtering, open ports, TLS, proxies, and portals"},
	{Num: "2", Action: MenuActionMonitor, Title: "Live Monitor", Desc: "Watch live signal, latency, drops, and room surveys"},
	{Num: "3", Action: MenuActionPolicies, Title: "Policy History", Desc: "Review past network checks and compare changes over time"},
	{Num: "4", Action: MenuActionSessions, Title: "Recorded Sessions", Desc: "Browse and replay saved monitoring and survey sessions"},
	{Num: "5", Action: MenuActionDoctor, Title: "System Check", Desc: "Check network adapters, permissions, and probe availability"},
	{Num: "6", Action: MenuActionDiagnose, Title: "Endpoint Diagnostics", Desc: "Trace endpoints, verify certificates, and run protocol checks"},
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

// MenuModel implements the persistent main menu for NetWatch.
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

func (m *MenuModel) Result() MenuAction { return m.action }
func (m *MenuModel) PrivacyMode() bool  { return m.privacyMode }
func (m *MenuModel) UPnPEnabled() bool  { return m.upnpEnabled }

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
		case "1", "2", "3", "4", "5", "6":
			for _, e := range mainMenuEntries {
				if e.Num == key {
					m.action = e.Action
					return m, tea.Quit
				}
			}
		case "a":
			m.action = MenuActionAliases
			return m, tea.Quit
		case "d":
			m.action = MenuActionDemo
			return m, tea.Quit
		case "0", "q", "esc":
			m.action = MenuActionExit
			return m, tea.Quit
		case "s":
			m.privacyMode = !m.privacyMode
			if m.privacyMode {
				m.statusNote = "Privacy mode on"
			} else {
				m.statusNote = "Privacy mode off"
			}
			return m, nil
		case "u":
			m.upnpEnabled = !m.upnpEnabled
			if m.upnpEnabled {
				m.statusNote = "UPnP router discovery on"
			} else {
				m.statusNote = "UPnP router discovery off"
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
	v.WindowTitle = "NetWatch"
	return v
}

func renderMenuView(m *MenuModel) string {
	th := m.th
	w, h := m.width, m.height
	if w <= 0 || h <= 0 {
		return ""
	}
	if w < 64 || h < 18 {
		msg := fmt.Sprintf("NetWatch\nTerminal too small (%dx%d).\nResize to at least 80x24.", w, h)
		box := th.Styles.ModalBox.Width(minInt(w-2, 42)).Render(msg)
		return ClampFrame(lipgloss.Place(w, h, lipgloss.Center, lipgloss.Center, box), w, h, th)
	}

	sep := th.Styles.ValueMuted.Render(strings.Repeat(th.Glyphs.Separator, w))

	// Calm top bar
	ver := m.versionStr
	if ver == "" {
		ver = "dev"
	}
	left1 := th.Styles.Wordmark.Render("NetWatch") + "  " + th.Styles.ValueMuted.Render("Know your network")
	var badges []string
	if m.privacyMode {
		badges = append(badges, th.Styles.Warning.Render("[PRIVACY]"))
	}
	if m.upnpEnabled {
		badges = append(badges, th.Styles.Accent.Render("UPnP on"))
	}
	if m.rawStored {
		badges = append(badges, th.Styles.Warning.Render("[RAW DB]"))
	}
	badges = append(badges, th.Styles.ValueMuted.Render(ver))
	right1 := strings.Join(badges, "  ")
	line1 := joinLeftRight(left1, right1, w)

	// Connection preview strip
	connCard := renderMenuPreviewCard(m, w)

	// Primary workflows centered cleanly without heavy nested boxes
	menuW := minInt(92, w-4)
	var rows []string
	rows = append(rows, "")
	rows = append(rows, th.Styles.SectionTitle.Render("START HERE"))
	rows = append(rows, "")

	cursorMark := "› "
	if th.Glyphs.ASCII {
		cursorMark = "> "
	}

	for i, e := range mainMenuEntries {
		prefix := "  "
		numStyle := th.Styles.ValueMuted
		titleStyle := th.Styles.Header
		descStyle := th.Styles.ValueMuted
		if i == m.cursor {
			prefix = th.Styles.Accent.Render(cursorMark)
			numStyle = th.Styles.Accent
			titleStyle = th.Styles.ValuePrimary
		}
		numTag := numStyle.Render(e.Num)
		titleTxt := titleStyle.Render(fmt.Sprintf("%-19s", e.Title))
		descMax := maxInt(16, menuW-26)
		descTxt := descStyle.Render(TruncateCell(e.Desc, descMax))
		rows = append(rows, TruncateStyled(prefix+numTag+"  "+titleTxt+"  "+descTxt, menuW))
		if h >= 26 && i < len(mainMenuEntries)-1 {
			rows = append(rows, "")
		}
	}

	// Secondary actions & privacy note
	rows = append(rows, "")
	rows = append(rows, th.Styles.ValueMuted.Render(strings.Repeat(th.Glyphs.Separator, minInt(menuW, 74))))
	privHint := "Privacy off"
	if m.privacyMode {
		privHint = "Privacy on"
	}
	upnpHint := "UPnP off"
	if m.upnpEnabled {
		upnpHint = "UPnP on"
	}
	secRow := formatKeyHints([]HelpBinding{
		{Key: "A", Desc: "Device names"},
		{Key: "D", Desc: "Try demo"},
		{Key: "S", Desc: privHint},
		{Key: "U", Desc: upnpHint},
	}, th)
	rows = append(rows, TruncateStyled(secRow, menuW))
	if !m.rawStored {
		rows = append(rows, th.Styles.ValueMuted.Render("Saved checks and sessions redact network names and IPs by default."))
	} else {
		rows = append(rows, th.Styles.Warning.Render("Raw identifier storage enabled (--raw-identifiers)."))
	}

	menuBlock := strings.Join(rows, "\n")
	if w > menuW+2 {
		menuBlock = lipgloss.PlaceHorizontal(w, lipgloss.Center, lipgloss.NewStyle().Width(menuW).Render(menuBlock))
	}

	// Footer
	footerKeys := formatKeyHints([]HelpBinding{
		{Key: "1-6", Desc: "Open"},
		{Key: uiUpDown(th), Desc: "Move"},
		{Key: "Enter", Desc: "Select"},
		{Key: "?", Desc: "Help"},
		{Key: "Q", Desc: "Quit"},
	}, th)
	rightFoot := ""
	if m.statusNote != "" {
		rightFoot = th.Styles.Accent.Render(TruncateCell(m.statusNote, maxInt(12, w/3)))
	}
	footer := sep + "\n" + joinLeftRight(footerKeys, rightFoot, w)

	body := line1 + "\n" + connCard + "\n" + menuBlock
	usedH := lipgloss.Height(body) + lipgloss.Height(footer) + 1
	if h > usedH {
		body += strings.Repeat("\n", h-usedH)
	}
	full := body + "\n" + footer

	if m.showHelp {
		bindings := []HelpBinding{
			{Key: "1 .. 6", Desc: "Open workflow directly"},
			{Key: "Up / Down / Enter", Desc: "Select highlighted workflow"},
			{Key: "A", Desc: "Manage friendly names for APs and routers"},
			{Key: "D", Desc: "Try synthetic walkthrough demo"},
			{Key: "S", Desc: "Toggle screen-sharing privacy mode"},
			{Key: "U", Desc: "Toggle opt-in UPnP router model lookup"},
			{Key: "0 / Q / Esc", Desc: "Exit NetWatch"},
		}
		modal := renderHelpModal(bindings, "Keyboard Shortcuts", w, th)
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
			th.Styles.ValuePrimary.Render("Current Network"),
			th.Styles.ValueMuted.Render("Checking adapter and gateway..."),
			innerW,
		)
		return th.Styles.Panel.Width(width).Render(body)
	}

	iface := p.Interface
	if iface == "" {
		iface = "-"
	}
	netPart := "Wired" + uiDot(th) + iface
	if p.SSID != "" {
		ssid := p.SSID
		if m.privacyMode {
			ssid = m.pseudo.SSID(ssid)
		}
		netPart = ssid
		if p.Security != "" && p.Security != "Unknown" {
			netPart += uiDot(th) + p.Security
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
	counts := fmt.Sprintf("%d sessions%s%d checks", p.SessionCount, uiDot(th), p.AuditCount)
	metaRight := th.Styles.ValueMuted.Render(counts) + "  " + connBadge

	line1 := joinLeftRight(
		th.Styles.ValuePrimary.Render(TruncateCell(netPart, maxInt(14, innerW/2))),
		metaRight,
		innerW,
	)
	line2 := TruncateStyled(
		th.Styles.ValueMuted.Render("Router: "+TruncateCell(routerPart, maxInt(14, innerW-24))+uiDot(th)+iface),
		innerW,
	)
	return th.Styles.Panel.Width(width).Render(line1 + "\n" + line2)
}
