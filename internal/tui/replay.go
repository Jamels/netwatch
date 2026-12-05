package tui

import (
	"fmt"
	"strings"
	"time"

	"charm.land/bubbles/v2/textinput"
	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"

	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/report"
	"github.com/Jamels/netwatch/internal/theme"
)

type replayTickMsg time.Time

var replaySpeeds = []float64{0.5, 1.0, 2.0, 5.0, 10.0}

// ReplayModel implements an interactive historical session player using Bubble Tea v2.
type ReplayModel struct {
	data       network.SessionData
	th         *theme.Theme
	width      int
	height     int
	evVP       viewport.Model
	filtered   []int // indices into data.Samples matching locFilter
	cursor     int   // index into filtered
	playing    bool
	speedIdx   int
	locFilters []string
	locFiltIdx int

	activeSeries chartSeries
	modal        modalKind
	expInput     textinput.Model
	expFmtIdx    int
	expErr       string
	statusNote   string
	warningNote  string
}

func NewReplayModel(data network.SessionData, th *theme.Theme, initialSpeed float64, initialLoc string) *ReplayModel {
	filters := []string{""}
	seen := map[string]bool{}
	for _, m := range data.Markers {
		if !m.Removed && m.Label != "" && !seen[m.Label] {
			seen[m.Label] = true
			filters = append(filters, m.Label)
		}
	}
	for _, s := range data.Samples {
		if s.MarkerLabel != "" && !seen[s.MarkerLabel] {
			seen[s.MarkerLabel] = true
			filters = append(filters, s.MarkerLabel)
		}
	}

	locIdx := 0
	if initialLoc != "" {
		for i, f := range filters {
			if strings.EqualFold(f, initialLoc) {
				locIdx = i
				break
			}
		}
	}

	spIdx := 1 // 1.0x
	for i, sp := range replaySpeeds {
		if initialSpeed == sp {
			spIdx = i
			break
		}
	}

	m := &ReplayModel{
		data:       data,
		th:         th,
		width:      100,
		height:     30,
		evVP:       viewport.New(viewport.WithWidth(96), viewport.WithHeight(6)),
		playing:    false,
		speedIdx:   spIdx,
		locFilters: filters,
		locFiltIdx: locIdx,
		expInput:   newThemedTextInput("replay-report.md", th),
	}
	m.rebuildFilter()
	return m
}

func (m *ReplayModel) rebuildFilter() {
	target := m.locFilters[m.locFiltIdx]
	m.filtered = m.filtered[:0]
	for i, s := range m.data.Samples {
		if target == "" || strings.EqualFold(s.MarkerLabel, target) {
			m.filtered = append(m.filtered, i)
		}
	}
	if m.cursor >= len(m.filtered) {
		m.cursor = maxInt(0, len(m.filtered)-1)
	}
}

func (m *ReplayModel) Init() tea.Cmd {
	return nil
}

func (m *ReplayModel) scheduleTick() tea.Cmd {
	if !m.playing || len(m.filtered) == 0 {
		return nil
	}
	baseMs := m.data.Config.IntervalMs
	if baseMs <= 0 {
		baseMs = 1000
	}
	delay := time.Duration(float64(baseMs)/replaySpeeds[m.speedIdx]) * time.Millisecond
	if delay < 40*time.Millisecond {
		delay = 40 * time.Millisecond
	}
	return tea.Tick(delay, func(t time.Time) tea.Msg {
		return replayTickMsg(t)
	})
}

func (m *ReplayModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		return m, nil

	case replayTickMsg:
		if !m.playing || len(m.filtered) == 0 {
			return m, nil
		}
		if m.cursor < len(m.filtered)-1 {
			m.cursor++
			return m, m.scheduleTick()
		}
		m.playing = false
		m.statusNote = "Reached end of recording"
		return m, nil

	case exportDoneMsg:
		if msg.err != nil {
			m.expErr = msg.err.Error()
			return m, nil
		}
		m.modal = modalNone
		m.expErr = ""
		m.statusNote = "Exported -> " + msg.path
		return m, nil

	case tea.KeyPressMsg:
		return m.handleKey(msg)
	}
	return m, nil
}

func (m *ReplayModel) handleKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	if key == "ctrl+c" {
		return m, tea.Quit
	}

	switch m.modal {
	case modalExport:
		switch key {
		case "esc":
			m.modal = modalNone
			m.expErr = ""
			m.expInput.Blur()
			return m, nil
		case "left", "shift+tab":
			m.expFmtIdx = (m.expFmtIdx - 1 + len(exportFormats)) % len(exportFormats)
			m.expInput.SetValue(report.DefaultOutputPath(m.data.Session, exportFormats[m.expFmtIdx]))
			return m, nil
		case "right", "tab":
			m.expFmtIdx = (m.expFmtIdx + 1) % len(exportFormats)
			m.expInput.SetValue(report.DefaultOutputPath(m.data.Session, exportFormats[m.expFmtIdx]))
			return m, nil
		case "enter":
			fmtStr := exportFormats[m.expFmtIdx]
			outPath := strings.TrimSpace(m.expInput.Value())
			data := m.data
			return m, func() tea.Msg {
				written, err := report.Export(data, fmtStr, outPath, false)
				return exportDoneMsg{path: written, err: err}
			}
		default:
			var cmd tea.Cmd
			m.expInput, cmd = m.expInput.Update(msg)
			return m, cmd
		}

	case modalIdentity:
		switch key {
		case "esc", "i", "q", "enter":
			m.modal = modalNone
			return m, nil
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

	switch key {
	case "q":
		return m, tea.Quit
	case "?":
		m.modal = modalHelp
		return m, nil
	case "i":
		m.modal = modalIdentity
		return m, nil
	case "d":
		m.modal = modalDistribution
		return m, nil
	case "e":
		m.modal = modalExport
		m.expErr = ""
		m.expInput.SetValue(report.DefaultOutputPath(m.data.Session, exportFormats[m.expFmtIdx]))
		return m, m.expInput.Focus()
	case "space":
		if len(m.filtered) == 0 {
			return m, nil
		}
		m.playing = !m.playing
		if m.playing && m.cursor >= len(m.filtered)-1 {
			m.cursor = 0
		}
		return m, m.scheduleTick()
	case "left", "h":
		m.playing = false
		if m.cursor > 0 {
			m.cursor--
		}
		return m, nil
	case "right", "l":
		m.playing = false
		if m.cursor < len(m.filtered)-1 {
			m.cursor++
		}
		return m, nil
	case "shift+left":
		m.playing = false
		m.cursor = maxInt(0, m.cursor-10)
		return m, nil
	case "shift+right":
		m.playing = false
		if len(m.filtered) > 0 {
			m.cursor = minInt(len(m.filtered)-1, m.cursor+10)
		}
		return m, nil
	case "home", "g":
		m.playing = false
		m.cursor = 0
		return m, nil
	case "end", "G":
		m.playing = false
		if len(m.filtered) > 0 {
			m.cursor = len(m.filtered) - 1
		}
		return m, nil
	case "+", "=":
		if m.speedIdx < len(replaySpeeds)-1 {
			m.speedIdx++
		}
		return m, nil
	case "-", "_":
		if m.speedIdx > 0 {
			m.speedIdx--
		}
		return m, nil
	case "1", "2", "3", "4", "5":
		idx := int(key[0] - '1')
		if idx >= 0 && idx < len(replaySpeeds) {
			m.speedIdx = idx
		}
		return m, nil
	case "f":
		m.playing = false
		m.locFiltIdx = (m.locFiltIdx + 1) % len(m.locFilters)
		m.rebuildFilter()
		return m, nil
	case "[":
		m.jumpEvent(-1)
		return m, nil
	case "]":
		m.jumpEvent(1)
		return m, nil
	case "tab":
		m.activeSeries = (m.activeSeries + 1) % 4
		return m, nil
	}
	return m, nil
}

func (m *ReplayModel) jumpEvent(dir int) {
	if len(m.filtered) == 0 || len(m.data.Events) == 0 {
		return
	}
	curSample := m.data.Samples[m.filtered[m.cursor]]
	curMs := curSample.ElapsedMs
	var targetMs int64 = -1
	if dir > 0 {
		for _, ev := range m.data.Events {
			if ev.ElapsedMs > curMs {
				targetMs = ev.ElapsedMs
				break
			}
		}
	} else {
		for i := len(m.data.Events) - 1; i >= 0; i-- {
			if m.data.Events[i].ElapsedMs < curMs {
				targetMs = m.data.Events[i].ElapsedMs
				break
			}
		}
	}
	if targetMs < 0 {
		return
	}
	bestIdx := m.cursor
	for i, sIdx := range m.filtered {
		if m.data.Samples[sIdx].ElapsedMs >= targetMs {
			bestIdx = i
			break
		}
	}
	m.cursor = bestIdx
}

func (m *ReplayModel) snapshot() dashboardSnapshot {
	var cur *network.Sample
	var prefix []network.Sample
	var evs []network.Event
	var elapsed time.Duration
	marker := ""

	if len(m.filtered) > 0 {
		sampleIdx := m.filtered[m.cursor]
		s := m.data.Samples[sampleIdx]
		cur = &s
		elapsed = time.Duration(s.ElapsedMs) * time.Millisecond
		marker = s.MarkerLabel
		for i := 0; i <= m.cursor; i++ {
			prefix = append(prefix, m.data.Samples[m.filtered[i]])
		}
		for _, ev := range m.data.Events {
			if ev.ElapsedMs <= s.ElapsedMs {
				evs = append(evs, ev)
			}
		}
	}

	filtName := m.locFilters[m.locFiltIdx]
	if filtName == "" {
		filtName = "ALL"
	}
	playState := "PAUSED"
	if m.playing {
		playState = "PLAYING"
	}
	notice := fmt.Sprintf("REPLAY %s %.1fx | %d/%d | FILTER:%s",
		playState, replaySpeeds[m.speedIdx], m.cursor+minInt(1, len(m.filtered)), len(m.filtered), filtName)
	if m.statusNote != "" {
		notice = m.statusNote + " | " + notice
	}

	return dashboardSnapshot{
		Mode:          network.SessionMode("replay"),
		SessionID:     m.data.Session.ID,
		SessionName:   m.data.Session.Name,
		IsDemo:        m.data.Session.IsDemo,
		PrivacyMode:   !m.data.Session.RawIdentifiers,
		RawStored:     m.data.Session.RawIdentifiers,
		Recording:     false,
		Paused:        !m.playing,
		Elapsed:       elapsed,
		MarkerLabel:   marker,
		Current:       cur,
		Samples:       prefix,
		Events:        evs,
		Locations:     m.locFilters[1:],
		ActiveSeries:  m.activeSeries,
		StatusNotice:  notice,
		WarningNotice: m.warningNote,
	}
}

func (m *ReplayModel) View() tea.View {
	snap := m.snapshot()
	rendered := renderDashboardView(snap, m.evVP, m.width, m.height, m.th)
	if m.modal != modalNone && m.width >= 50 && m.height >= 16 {
		var modalStr string
		switch m.modal {
		case modalExport:
			modalStr = renderExportModal(m.expInput, m.expFmtIdx, m.expErr, m.width, m.th)
		case modalIdentity:
			modalStr = renderIdentityModal(snap, m.width, m.height, m.th)
		case modalDistribution:
			modalStr = renderDistributionModal(snap, m.width, m.height, m.th)
		case modalHelp:
			modalStr = renderHelpModal(ReplayHelpBindings(), "REPLAY KEYBOARD SHORTCUTS", m.width, m.th)
		}
		rendered = ClampFrame(renderModalOverlay(rendered, modalStr, m.width, m.height), m.width, m.height, m.th)
	}
	v := tea.NewView(rendered)
	v.AltScreen = true
	v.WindowTitle = "NetWatch — Session Replay"
	return v
}
