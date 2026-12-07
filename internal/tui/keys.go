package tui

// HelpBinding describes one keyboard shortcut shown in the Help modal and footer.
type HelpBinding struct {
	Key  string
	Desc string
}

// DashboardHelpBindings lists all live dashboard shortcuts.
func DashboardHelpBindings() []HelpBinding {
	return []HelpBinding{
		{Key: "M", Desc: "Mark current room or location"},
		{Key: "R", Desc: "Start or stop saving session"},
		{Key: "P", Desc: "Pause or resume live sampling"},
		{Key: "I", Desc: "View network, AP, and router details"},
		{Key: "D", Desc: "View signal quality & room summary"},
		{Key: "A", Desc: "Name current access point or router"},
		{Key: "S", Desc: "Toggle screen-sharing privacy mode"},
		{Key: "E", Desc: "Export report (Markdown, CSV, JSON, bundle)"},
		{Key: "Tab", Desc: "Cycle panel focus"},
		{Key: "Left / Right", Desc: "Switch chart metric (Signal / Internet / Gateway / Loss)"},
		{Key: "Up / Down", Desc: "Scroll event log"},
		{Key: "Enter", Desc: "Confirm dialog or pick recent location"},
		{Key: "?", Desc: "Show or hide shortcuts"},
		{Key: "Esc / Q", Desc: "Close dialog, or return to main menu"},
		{Key: "Ctrl+C", Desc: "Exit immediately"},
	}
}

// ReplayHelpBindings lists all session replay shortcuts.
func ReplayHelpBindings() []HelpBinding {
	return []HelpBinding{
		{Key: "Space", Desc: "Play or pause replay"},
		{Key: "Left / Right", Desc: "Step back / forward 1 sample"},
		{Key: "Shift+Left/Right", Desc: "Jump back / forward 10 samples"},
		{Key: "[ / ]", Desc: "Jump to previous / next event"},
		{Key: "+ / -", Desc: "Adjust playback speed (0.5x to 10x)"},
		{Key: "1..5", Desc: "Set speed (0.5x, 1x, 2x, 5x, 10x)"},
		{Key: "F", Desc: "Filter by marked location"},
		{Key: "I", Desc: "View network, AP, and router details"},
		{Key: "D", Desc: "View signal quality & room summary"},
		{Key: "Tab", Desc: "Switch chart metric"},
		{Key: "Home / End", Desc: "Jump to start / end of session"},
		{Key: "E", Desc: "Export this session"},
		{Key: "?", Desc: "Show or hide shortcuts"},
		{Key: "Esc / Q", Desc: "Close dialog, or return to main menu"},
	}
}
