package tui

// HelpBinding describes one keyboard shortcut shown in the Help modal and footer.
type HelpBinding struct {
	Key  string
	Desc string
}

// DashboardHelpBindings lists all live dashboard shortcuts.
func DashboardHelpBindings() []HelpBinding {
	return []HelpBinding{
		{Key: "S", Desc: "Toggle screen-sharing privacy mode (redacts live IDs)"},
		{Key: "I", Desc: "Inspect full Network / AP / Router details & sources"},
		{Key: "D", Desc: "Show signal distribution, location health & correlations"},
		{Key: "A", Desc: "Assign manual friendly name to current AP or Router"},
		{Key: "M", Desc: "Mark current physical location (recording continues)"},
		{Key: "R", Desc: "Start or stop SQLite session recording"},
		{Key: "P", Desc: "Pause or resume sampling"},
		{Key: "E", Desc: "Export current/last session (Markdown, CSV, JSON, Bundle)"},
		{Key: "Tab", Desc: "Switch focused panel (Telemetry / Events / Locations)"},
		{Key: "Left / Right", Desc: "Cycle telemetry chart metric (RSSI / GW / Ext / Loss)"},
		{Key: "Up / Down", Desc: "Scroll event log"},
		{Key: "Enter", Desc: "Confirm active dialog or quick-pick location"},
		{Key: "?", Desc: "Toggle this keyboard shortcuts help overlay"},
		{Key: "Esc", Desc: "Dismiss current dialog or overlay"},
		{Key: "Q / Ctrl+C", Desc: "Safely stop and exit NetWatch"},
	}
}

// ReplayHelpBindings lists all session replay shortcuts.
func ReplayHelpBindings() []HelpBinding {
	return []HelpBinding{
		{Key: "Space", Desc: "Play or pause session replay"},
		{Key: "Left / Right", Desc: "Step backward / forward 1 sample"},
		{Key: "Shift+Left/Right", Desc: "Jump backward / forward 10 samples"},
		{Key: "[ / ]", Desc: "Jump to previous / next significant event"},
		{Key: "+ / -", Desc: "Increase or decrease playback speed (0.5x..10x)"},
		{Key: "1..5", Desc: "Set speed directly (0.5x, 1x, 2x, 5x, 10x)"},
		{Key: "F", Desc: "Cycle location filter"},
		{Key: "I", Desc: "Inspect recorded Network / AP / Router metadata"},
		{Key: "D", Desc: "Show signal distribution, location health & correlations"},
		{Key: "Home / End", Desc: "Jump to start / end of recording"},
		{Key: "E", Desc: "Export this session"},
		{Key: "?", Desc: "Toggle help overlay"},
		{Key: "Esc", Desc: "Dismiss dialog"},
		{Key: "Q / Ctrl+C", Desc: "Quit replay"},
	}
}
