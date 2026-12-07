package tui

import (
	"fmt"
	"strings"
	"time"

	"charm.land/bubbles/v2/textinput"
	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"

	"github.com/Jamels/netwatch/internal/config"
	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/privacy"
	"github.com/Jamels/netwatch/internal/report"
	"github.com/Jamels/netwatch/internal/sampling"
	"github.com/Jamels/netwatch/internal/theme"
)

// RecorderCallbacks wires TUI start/stop recording, alias persistence, and export actions.
type RecorderCallbacks struct {
	StartRecording func(name string) (sessionID string, onSample sampling.SampleHandler, onEvent sampling.EventHandler, onMark sampling.MarkerOpener, err error)
	StopRecording  func(sessionID string, missed int64, dur time.Duration) error
	LoadSession    func(sessionID string) (network.SessionData, error)
	SaveAlias      func(kind, key, alias string) error
	ListAliases    func() config.AliasesConfig
	DeleteAlias    func(key string) error
}

type sampleUpdateMsg sampling.SampleUpdate
type eventMsg network.Event
type exportDoneMsg struct {
	path string
	err  error
}
type aliasSavedMsg struct {
	kind  string
	key   string
	alias string
	err   error
}
type aliasDeletedMsg struct {
	key string
	err error
}
type clockTickMsg time.Time

// DashboardModel implements the live Bubble Tea v2 TUI for dashboard, survey, monitor, and demo modes.
type DashboardModel struct {
	engine      *sampling.Engine
	th          *theme.Theme
	mode        network.SessionMode
	sessID      string
	sessName    string
	isDemo      bool
	cfg         network.SessionConfig
	caps        network.CapabilityReport
	recCB       RecorderCallbacks
	privacyMode bool
	rawStored   bool
	privPseudo  *privacy.Pseudonymizer

	width  int
	height int

	recording     bool
	paused        bool
	startedAt     time.Time
	markerLbl     string
	current       *network.Sample
	currentLive   *network.Sample
	currentStored *network.Sample
	samples       []network.Sample
	events        []network.Event
	locations     []string

	focus        focusPanel
	activeSeries chartSeries
	evVP         viewport.Model

	modal        modalKind
	locInput     textinput.Model
	locSelIdx    int
	expInput     textinput.Model
	expFmtIdx    int
	expErr       string
	aliasInput   textinput.Model
	aliasKindIdx int
	aliasRows    []AliasRow
	aliasSelIdx  int
	aliasErr     string
	statusNote   string
	warningNote  string
}

type DashboardOptions struct {
	Engine      *sampling.Engine
	Theme       *theme.Theme
	Mode        network.SessionMode
	SessionID   string
	SessionName string
	IsDemo      bool
	Recording   bool
	LivePrivacy bool
	RawStored   bool
	SessionCfg  network.SessionConfig
	Caps        network.CapabilityReport
	Callbacks   RecorderCallbacks
	InitWidth   int
	InitHeight  int
}

func NewDashboardModel(opts DashboardOptions) *DashboardModel {
	w, h := opts.InitWidth, opts.InitHeight
	if w <= 0 {
		w = 100
	}
	if h <= 0 {
		h = 30
	}
	m := &DashboardModel{
		engine:      opts.Engine,
		th:          opts.Theme,
		mode:        opts.Mode,
		sessID:      opts.SessionID,
		sessName:    opts.SessionName,
		isDemo:      opts.IsDemo,
		cfg:         opts.SessionCfg,
		caps:        opts.Caps,
		recCB:       opts.Callbacks,
		privacyMode: opts.LivePrivacy,
		rawStored:   opts.RawStored,
		privPseudo:  privacy.NewPseudonymizer(false),
		width:       w,
		height:      h,
		recording:   opts.Recording,
		startedAt:   time.Now(),
		evVP:        viewport.New(viewport.WithWidth(maxInt(20, w-4)), viewport.WithHeight(6)),
		locInput:    newThemedTextInput("e.g. Office, Kitchen, Garage", opts.Theme),
		expInput:    newThemedTextInput("netwatch-report.md", opts.Theme),
		aliasInput:  newThemedTextInput("e.g. Office Mesh AP or Main Router", opts.Theme),
	}
	if opts.Engine != nil {
		m.samples = opts.Engine.RingSamples()
		m.events = opts.Engine.RingEvents()
		_, _, paused, rec, lbl, _ := opts.Engine.Stats()
		m.paused = paused
		m.recording = rec
		m.markerLbl = lbl
		if len(m.samples) > 0 {
			last := m.samples[len(m.samples)-1]
			m.current = &last
			m.currentStored = &last
		}
	}
	return m
}

// ApplySampleUpdate applies a live/stored sample pair to the dashboard state.
func (m *DashboardModel) ApplySampleUpdate(u sampling.SampleUpdate) {
	_, _ = m.Update(sampleUpdateMsg(u))
}

// ApplyEvent appends an event to the dashboard state.
func (m *DashboardModel) ApplyEvent(ev network.Event) {
	_, _ = m.Update(eventMsg(ev))
}

func (m *DashboardModel) Init() tea.Cmd {
	return tea.Batch(
		waitLiveUpdateCmd(m.engine),
		waitEventCmd(m.engine),
		tickClockCmd(),
	)
}

func waitLiveUpdateCmd(eng *sampling.Engine) tea.Cmd {
	if eng == nil {
		return nil
	}
	return func() tea.Msg {
		u, ok := <-eng.LiveUpdates()
		if !ok {
			return nil
		}
		return sampleUpdateMsg(u)
	}
}

func waitEventCmd(eng *sampling.Engine) tea.Cmd {
	if eng == nil {
		return nil
	}
	return func() tea.Msg {
		ev, ok := <-eng.Events()
		if !ok {
			return nil
		}
		return eventMsg(ev)
	}
}

func tickClockCmd() tea.Cmd {
	return tea.Tick(time.Second, func(t time.Time) tea.Msg {
		return clockTickMsg(t)
	})
}

func (m *DashboardModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		return m, nil

	case sampleUpdateMsg:
		u := sampling.SampleUpdate(msg)
		if m.currentStored != nil && len(m.samples) > 0 && u.Stored.Seq == m.currentStored.Seq && m.samples[len(m.samples)-1].Seq == u.Stored.Seq {
			return m, waitLiveUpdateCmd(m.engine)
		}
		liveCopy := u.Live
		storedCopy := u.Stored
		m.currentLive = &liveCopy
		m.currentStored = &storedCopy
		m.current = &liveCopy
		if m.privacyMode {
			m.current = &storedCopy
		}
		m.samples = append(m.samples, storedCopy)
		if len(m.samples) > 1200 {
			m.samples = m.samples[len(m.samples)-1200:]
		}
		if liveCopy.MarkerLabel != "" {
			m.markerLbl = liveCopy.MarkerLabel
			m.rememberLocation(liveCopy.MarkerLabel)
		}
		return m, waitLiveUpdateCmd(m.engine)

	case eventMsg:
		ev := network.Event(msg)
		if len(m.events) > 0 {
			prev := m.events[len(m.events)-1]
			if prev.ElapsedMs == ev.ElapsedMs && prev.Type == ev.Type && prev.Message == ev.Message {
				return m, waitEventCmd(m.engine)
			}
		}
		m.events = append(m.events, ev)
		if len(m.events) > 500 {
			m.events = m.events[len(m.events)-500:]
		}
		return m, waitEventCmd(m.engine)

	case clockTickMsg:
		return m, tickClockCmd()

	case exportDoneMsg:
		if msg.err != nil {
			m.expErr = msg.err.Error()
			m.warningNote = "Export failed: " + msg.err.Error()
			return m, nil
		}
		m.modal = modalNone
		m.expErr = ""
		m.warningNote = ""
		m.statusNote = "Saved " + msg.path
		return m, nil

	case aliasSavedMsg:
		if msg.err != nil {
			m.aliasErr = msg.err.Error()
			return m, nil
		}
		m.modal = modalNone
		m.aliasErr = ""
		m.aliasInput.Reset()
		m.aliasInput.Blur()
		m.warningNote = ""
		m.statusNote = "Saved name: " + msg.alias
		m.refreshAliasRows()
		// Immediately reflect on in-memory live sample too so UI updates before next tick
		if m.currentLive != nil {
			if msg.kind == "ap" {
				m.currentLive.Wireless.APAlias = network.OKString(msg.alias, "manual", time.Now())
			} else if msg.kind == "router" {
				m.currentLive.Perf.RouterAlias = network.OKString(msg.alias, "manual", time.Now())
			}
		}
		return m, nil

	case aliasDeletedMsg:
		if msg.err != nil {
			m.aliasErr = msg.err.Error()
			return m, nil
		}
		m.aliasErr = ""
		m.statusNote = "Removed device name"
		m.refreshAliasRows()
		return m, nil

	case tea.KeyPressMsg:
		return m.handleKey(msg)
	}
	return m, nil
}

func (m *DashboardModel) handleKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	key := msg.String()

	// Always allow Ctrl+C safe interrupt even inside modals
	if key == "ctrl+c" {
		m.cleanupRecording()
		return m, tea.Quit
	}

	switch m.modal {
	case modalLocation:
		switch key {
		case "esc":
			m.modal = modalNone
			m.locInput.Blur()
			return m, nil
		case "up":
			if len(m.locations) > 0 {
				m.locSelIdx = (m.locSelIdx - 1 + len(m.locations)) % len(m.locations)
			}
			return m, nil
		case "down":
			if len(m.locations) > 0 {
				m.locSelIdx = (m.locSelIdx + 1) % len(m.locations)
			}
			return m, nil
		case "enter":
			label := strings.TrimSpace(m.locInput.Value())
			if label == "" && len(m.locations) > 0 && m.locSelIdx < len(m.locations) {
				label = m.locations[m.locSelIdx]
			}
			if label != "" && m.engine != nil {
				if _, err := m.engine.MarkLocation(label); err != nil {
					m.warningNote = err.Error()
				} else {
					m.markerLbl = label
					m.rememberLocation(label)
					m.statusNote = "Location: " + label
					m.warningNote = ""
				}
			}
			m.modal = modalNone
			m.locInput.Reset()
			m.locInput.Blur()
			return m, nil
		default:
			var cmd tea.Cmd
			m.locInput, cmd = m.locInput.Update(msg)
			return m, cmd
		}

	case modalExport:
		switch key {
		case "esc":
			m.modal = modalNone
			m.expErr = ""
			m.expInput.Blur()
			return m, nil
		case "left", "shift+tab":
			m.expFmtIdx = (m.expFmtIdx - 1 + len(exportFormats)) % len(exportFormats)
			m.expInput.SetValue(m.defaultExportPath())
			return m, nil
		case "right", "tab":
			m.expFmtIdx = (m.expFmtIdx + 1) % len(exportFormats)
			m.expInput.SetValue(m.defaultExportPath())
			return m, nil
		case "enter":
			format := exportFormats[m.expFmtIdx]
			outPath := strings.TrimSpace(m.expInput.Value())
			return m, m.runExportCmd(format, outPath)
		default:
			var cmd tea.Cmd
			m.expInput, cmd = m.expInput.Update(msg)
			return m, cmd
		}

	case modalAlias:
		switch key {
		case "esc":
			m.modal = modalNone
			m.aliasErr = ""
			m.aliasInput.Blur()
			return m, nil
		case "left", "shift+tab":
			m.aliasKindIdx = (m.aliasKindIdx + 2) % 3
			m.aliasErr = ""
			if m.aliasKindIdx == 2 {
				m.refreshAliasRows()
				m.aliasInput.Blur()
				return m, nil
			}
			return m, m.aliasInput.Focus()
		case "right", "tab":
			m.aliasKindIdx = (m.aliasKindIdx + 1) % 3
			m.aliasErr = ""
			if m.aliasKindIdx == 2 {
				m.refreshAliasRows()
				m.aliasInput.Blur()
				return m, nil
			}
			return m, m.aliasInput.Focus()
		case "up":
			if m.aliasKindIdx == 2 && len(m.aliasRows) > 0 {
				m.aliasSelIdx = (m.aliasSelIdx - 1 + len(m.aliasRows)) % len(m.aliasRows)
				return m, nil
			}
		case "down":
			if m.aliasKindIdx == 2 && len(m.aliasRows) > 0 {
				m.aliasSelIdx = (m.aliasSelIdx + 1) % len(m.aliasRows)
				return m, nil
			}
		case "d", "backspace", "delete":
			if m.aliasKindIdx == 2 && len(m.aliasRows) > 0 && m.aliasSelIdx < len(m.aliasRows) {
				if m.recCB.DeleteAlias == nil {
					m.aliasErr = "alias deletion unavailable in current mode"
					return m, nil
				}
				row := m.aliasRows[m.aliasSelIdx]
				delFn := m.recCB.DeleteAlias
				return m, func() tea.Msg {
					return aliasDeletedMsg{key: row.Key, err: delFn(row.Key)}
				}
			}
		case "enter":
			if m.aliasKindIdx == 2 {
				m.modal = modalNone
				return m, nil
			}
			alias := strings.TrimSpace(m.aliasInput.Value())
			if alias == "" {
				m.aliasErr = "alias name cannot be empty"
				return m, nil
			}
			kind, targetKey := m.currentAliasTarget()
			if targetKey == "" {
				m.aliasErr = "selected device identifier unavailable on current connection"
				return m, nil
			}
			if m.recCB.SaveAlias == nil {
				m.aliasErr = "alias saving unavailable in current mode"
				return m, nil
			}
			saveFn := m.recCB.SaveAlias
			return m, func() tea.Msg {
				err := saveFn(kind, targetKey, alias)
				return aliasSavedMsg{kind: kind, key: targetKey, alias: alias, err: err}
			}
		}
		if m.aliasKindIdx != 2 {
			var cmd tea.Cmd
			m.aliasInput, cmd = m.aliasInput.Update(msg)
			return m, cmd
		}
		return m, nil

	case modalIdentity:
		switch key {
		case "esc", "i", "q", "enter":
			m.modal = modalNone
			return m, nil
		case "s":
			m.togglePrivacyMode()
			return m, nil
		case "a":
			m.modal = modalNone
			return m.openAliasModal()
		}
		return m, nil

	case modalDistribution:
		switch key {
		case "esc", "d", "q", "enter":
			m.modal = modalNone
			return m, nil
		}
		return m, nil

	case modalHelp:
		switch key {
		case "esc", "?", "q", "enter":
			m.modal = modalNone
			return m, nil
		}
		return m, nil
	}

	// Normal dashboard keys
	switch key {
	case "q", "esc":
		m.cleanupRecording()
		return m, tea.Quit
	case "s":
		m.togglePrivacyMode()
		return m, nil
	case "i":
		m.modal = modalIdentity
		return m, nil
	case "d":
		m.modal = modalDistribution
		return m, nil
	case "a":
		return m.openAliasModal()
	case "m":
		m.modal = modalLocation
		m.locInput.Reset()
		m.locSelIdx = 0
		return m, m.locInput.Focus()
	case "e":
		m.modal = modalExport
		m.expErr = ""
		m.expInput.SetValue(m.defaultExportPath())
		return m, m.expInput.Focus()
	case "?":
		m.modal = modalHelp
		return m, nil
	case "p":
		m.paused = !m.paused
		if m.engine != nil {
			m.engine.SetPaused(m.paused)
		}
		if m.paused {
			m.statusNote = "Paused"
		} else {
			m.statusNote = "Resumed"
		}
		return m, nil
	case "r":
		m.toggleRecording()
		return m, nil
	case "tab":
		m.focus = (m.focus + 1) % 3
		return m, nil
	case "left":
		m.activeSeries = (m.activeSeries + 3) % 4
		return m, nil
	case "right":
		m.activeSeries = (m.activeSeries + 1) % 4
		return m, nil
	case "up":
		m.evVP.ScrollUp(1)
		return m, nil
	case "down":
		m.evVP.ScrollDown(1)
		return m, nil
	}
	return m, nil
}

func (m *DashboardModel) togglePrivacyMode() {
	m.privacyMode = !m.privacyMode
	if m.privacyMode {
		if m.currentStored != nil {
			m.current = m.currentStored
		}
		m.statusNote = "Privacy mode on"
		m.warningNote = ""
	} else {
		if m.currentLive != nil {
			m.current = m.currentLive
		}
		m.statusNote = "Privacy mode off"
		m.warningNote = ""
	}
}

func (m *DashboardModel) openAliasModal() (tea.Model, tea.Cmd) {
	if m.privacyMode {
		m.warningNote = "Turn off privacy mode [S] before naming devices"
		return m, nil
	}
	m.refreshAliasRows()
	apTarget, routerTarget := m.aliasTargets()
	switch {
	case apTarget != "":
		m.aliasKindIdx = 0
	case routerTarget != "":
		m.aliasKindIdx = 1
	default:
		m.aliasKindIdx = 2
	}
	m.aliasErr = ""
	m.aliasInput.Reset()
	m.modal = modalAlias
	if m.aliasKindIdx == 2 {
		return m, nil
	}
	return m, m.aliasInput.Focus()
}

func (m *DashboardModel) refreshAliasRows() {
	m.aliasRows = m.aliasRows[:0]
	if m.recCB.ListAliases == nil {
		return
	}
	cfg := m.recCB.ListAliases()
	for k, v := range cfg.AccessPoints {
		m.aliasRows = append(m.aliasRows, AliasRow{Kind: "ap", Key: k, Alias: v})
	}
	for k, v := range cfg.Routers {
		m.aliasRows = append(m.aliasRows, AliasRow{Kind: "router", Key: k, Alias: v})
	}
	// Deterministic sort: ap before router, then by key
	for i := 0; i < len(m.aliasRows); i++ {
		for j := i + 1; j < len(m.aliasRows); j++ {
			if m.aliasRows[j].Kind < m.aliasRows[i].Kind ||
				(m.aliasRows[j].Kind == m.aliasRows[i].Kind && m.aliasRows[j].Key < m.aliasRows[i].Key) {
				m.aliasRows[i], m.aliasRows[j] = m.aliasRows[j], m.aliasRows[i]
			}
		}
	}
	if m.aliasSelIdx >= len(m.aliasRows) {
		m.aliasSelIdx = maxInt(0, len(m.aliasRows)-1)
	}
}

func (m *DashboardModel) aliasTargets() (apTarget, routerTarget string) {
	live := m.currentLive
	if live == nil {
		live = m.current
	}
	if live == nil {
		return "", ""
	}
	if live.Wireless.BSSID.Status.IsAvailable() {
		apTarget = strings.TrimSpace(live.Wireless.BSSID.Value)
	}
	if live.Perf.GatewayMAC.Status.IsAvailable() && strings.TrimSpace(live.Perf.GatewayMAC.Value) != "" {
		routerTarget = strings.TrimSpace(live.Perf.GatewayMAC.Value)
	} else if live.Perf.GatewayIP.Status.IsAvailable() {
		routerTarget = strings.TrimSpace(live.Perf.GatewayIP.Value)
	}
	return apTarget, routerTarget
}

func (m *DashboardModel) currentAliasTarget() (kind string, key string) {
	apTarget, routerTarget := m.aliasTargets()
	if m.aliasKindIdx == 0 {
		return "ap", apTarget
	}
	return "router", routerTarget
}

func (m *DashboardModel) activeSample() *network.Sample {
	if m.privacyMode {
		if m.currentStored != nil && !m.currentStored.RawIdentifiers {
			return m.currentStored
		}
		src := m.currentLive
		if src == nil {
			src = m.currentStored
		}
		if src == nil {
			src = m.current
		}
		if src == nil {
			return nil
		}
		cp := src.Clone()
		// Force strict screen-sharing pseudonymization in memory
		if m.privPseudo == nil {
			m.privPseudo = privacy.NewPseudonymizer(false)
		}
		m.privPseudo.SanitizeSample(&cp)
		return &cp
	}
	if m.currentLive != nil {
		return m.currentLive
	}
	return m.current
}

func (m *DashboardModel) toggleRecording() {
	if m.recording {
		m.cleanupRecording()
		m.recording = false
		m.statusNote = "Recording stopped"
		return
	}
	if m.recCB.StartRecording == nil {
		m.warningNote = "Recording unavailable in this mode"
		return
	}
	name := m.sessName
	if name == "" {
		name = string(m.mode) + "-" + time.Now().Format("150405")
	}
	id, onSample, onEvent, onMark, err := m.recCB.StartRecording(name)
	if err != nil {
		m.warningNote = "Could not start recording: " + err.Error()
		return
	}
	m.sessID = id
	m.sessName = name
	m.recording = true
	m.startedAt = time.Now()
	if m.engine != nil {
		m.engine.SetHandlers(onSample, onEvent, onMark)
		m.engine.SetRecording(true, id)
	}
	m.statusNote = "Recording started"
	m.warningNote = ""
}

func (m *DashboardModel) cleanupRecording() {
	if !m.recording || m.recCB.StopRecording == nil {
		return
	}
	var missed int64
	elapsed := time.Since(m.startedAt)
	if m.engine != nil {
		_, missed, _, _, _, elapsed = m.engine.Stats()
		m.engine.SetHandlers(nil, nil, nil)
		m.engine.SetRecording(false, "")
	}
	_ = m.recCB.StopRecording(m.sessID, missed, elapsed)
	m.recording = false
}

func (m *DashboardModel) defaultExportPath() string {
	format := exportFormats[m.expFmtIdx]
	id := m.sessID
	if id == "" {
		id = "live-" + time.Now().Format("20060102-150405")
	}
	return report.DefaultOutputPath(network.Session{ID: id, Name: m.sessName}, format)
}

func (m *DashboardModel) runExportCmd(format, outPath string) tea.Cmd {
	snap := m.snapshot()
	// Defense-in-depth: strip transient LiveMessage before building export session data
	cleanEvents := make([]network.Event, len(snap.Events))
	for i, ev := range snap.Events {
		ev.LiveMessage = ""
		cleanEvents[i] = ev
	}
	snap.Events = cleanEvents

	cfg := m.cfg
	caps := m.caps
	loadFn := m.recCB.LoadSession
	sessID := m.sessID
	return func() tea.Msg {
		var data network.SessionData
		if loadFn != nil && sessID != "" {
			if loaded, err := loadFn(sessID); err == nil && len(loaded.Samples) > 0 {
				data = loaded
			}
		}
		if len(data.Samples) == 0 {
			data = ComputeLiveSessionData(snap, cfg, caps)
		}
		written, err := report.Export(data, format, outPath, false)
		return exportDoneMsg{path: written, err: err}
	}
}

func (m *DashboardModel) rememberLocation(lbl string) {
	if lbl == "" {
		return
	}
	for _, existing := range m.locations {
		if existing == lbl {
			return
		}
	}
	m.locations = append(m.locations, lbl)
}

func (m *DashboardModel) snapshot() dashboardSnapshot {
	elapsed := time.Since(m.startedAt)
	if m.engine != nil {
		_, _, _, _, _, e := m.engine.Stats()
		elapsed = e
	}
	return dashboardSnapshot{
		Mode:          m.mode,
		SessionID:     m.sessID,
		SessionName:   m.sessName,
		IsDemo:        m.isDemo,
		PrivacyMode:   m.privacyMode,
		RawStored:     m.rawStored,
		Recording:     m.recording,
		Paused:        m.paused,
		Elapsed:       elapsed,
		MarkerLabel:   m.markerLbl,
		Current:       m.activeSample(),
		Samples:       m.samples,
		Events:        m.events,
		Locations:     m.locations,
		Focus:         m.focus,
		ActiveSeries:  m.activeSeries,
		StatusNotice:  m.statusNote,
		WarningNotice: m.warningNote,
	}
}

func (m *DashboardModel) View() tea.View {
	snap := m.snapshot()
	rendered := renderDashboardView(snap, m.evVP, m.width, m.height, m.th)
	if m.modal != modalNone && m.width >= 50 && m.height >= 16 {
		var modalStr string
		switch m.modal {
		case modalLocation:
			modalStr = renderLocationModal(m.locInput, m.locations, m.locSelIdx, m.width, m.th)
		case modalExport:
			modalStr = renderExportModal(m.expInput, m.expFmtIdx, m.expErr, m.width, m.th)
		case modalIdentity:
			modalStr = renderIdentityModal(snap, m.width, m.height, m.th)
		case modalDistribution:
			modalStr = renderDistributionModal(snap, m.width, m.height, m.th)
		case modalAlias:
			apTarget, routerTarget := m.aliasTargets()
			modalStr = renderAliasModal(m.aliasInput, m.aliasKindIdx, apTarget, routerTarget, m.aliasRows, m.aliasSelIdx, m.aliasErr, m.width, m.th)
		case modalHelp:
			modalStr = renderHelpModal(DashboardHelpBindings(), "Keyboard Shortcuts", m.width, m.th)
		}
		rendered = ClampFrame(renderModalOverlay(rendered, modalStr, m.width, m.height), m.width, m.height, m.th)
	}
	v := tea.NewView(rendered)
	v.AltScreen = true
	v.WindowTitle = fmt.Sprintf("NetWatch — %s", friendlyModeName(m.mode, false))
	return v
}
