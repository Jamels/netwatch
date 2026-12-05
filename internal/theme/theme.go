package theme

import (
	"fmt"
	"image/color"
	"io"
	"os"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/colorprofile"
	"github.com/charmbracelet/x/ansi"

	"github.com/Jamels/netwatch/internal/config"
)

// Palette holds semantic colors for a NetWatch theme.
type Palette struct {
	Name       string
	Background color.Color
	Surface    color.Color
	Border     color.Color
	Accent     color.Color
	Secondary  color.Color
	Healthy    color.Color
	Warning    color.Color
	Critical   color.Color
	Foreground color.Color
	Muted      color.Color
	IsLight    bool
}

// Glyphs defines character sets for Unicode or pure-ASCII rendering.
type Glyphs struct {
	ASCII      bool
	Spark      []rune
	BarFull    string
	BarEmpty   string
	Border     lipgloss.Border
	Bullet     string
	RecDot     string
	PauseMark  string
	Separator  string
	PlotHoriz  rune
	PlotVert   rune
	PlotTL     rune
	PlotTR     rune
	PlotBL     rune
	PlotBR     rune
	AxisTee    rune
	AxisCorner rune
}

// Styles groups prebuilt Lip Gloss v2 styles for the dashboard and CLI.
type Styles struct {
	AppFrame     lipgloss.Style
	Header       lipgloss.Style
	HeaderMode   lipgloss.Style
	Wordmark     lipgloss.Style
	SectionTitle lipgloss.Style
	Panel        lipgloss.Style
	PanelFocused lipgloss.Style
	ValuePrimary lipgloss.Style
	ValueMuted   lipgloss.Style
	Label        lipgloss.Style
	Healthy      lipgloss.Style
	Warning      lipgloss.Style
	Critical     lipgloss.Style
	Accent       lipgloss.Style
	Secondary    lipgloss.Style
	RecBadge     lipgloss.Style
	PauseBadge   lipgloss.Style
	DemoBadge    lipgloss.Style
	Footer       lipgloss.Style
	KeyCap       lipgloss.Style
	KeyDesc      lipgloss.Style
	ModalBox     lipgloss.Style
}

// Theme encapsulates palette, glyphs, color profile, and styles.
type Theme struct {
	Name    string
	Palette Palette
	Glyphs  Glyphs
	Profile colorprofile.Profile
	NoColor bool
	Styles  Styles
}

// CyberpunkTokens returns the exact default cyberpunk hex design tokens.
func CyberpunkTokens() config.ThemeTokens {
	return config.ThemeTokens{
		Name:       "cyberpunk",
		Background: "#090D12",
		Surface:    "#111820",
		Border:     "#263440",
		Accent:     "#00E5FF",
		Secondary:  "#FFCC00",
		Healthy:    "#39FF88",
		Warning:    "#FFB020",
		Critical:   "#FF4057",
		Foreground: "#E2E8F0",
		Muted:      "#94A3B8",
	}
}

func MinimalTokens() config.ThemeTokens {
	return config.ThemeTokens{
		Name:       "minimal",
		Background: "#101418",
		Surface:    "#181E24",
		Border:     "#34404D",
		Accent:     "#60A5FA",
		Secondary:  "#EAB308",
		Healthy:    "#4ADE80",
		Warning:    "#FBBF24",
		Critical:   "#F87171",
		Foreground: "#F1F5F9",
		Muted:      "#94A3B8",
	}
}

func LightTokens() config.ThemeTokens {
	return config.ThemeTokens{
		Name:       "light",
		Background: "#F8FAFC",
		Surface:    "#EEF2F6",
		Border:     "#CBD5E1",
		Accent:     "#0369A1",
		Secondary:  "#B45309",
		Healthy:    "#15803D",
		Warning:    "#B45309",
		Critical:   "#B91C1C",
		Foreground: "#0F172A",
		Muted:      "#475569",
	}
}

func MonoTokens() config.ThemeTokens {
	return config.ThemeTokens{
		Name:       "mono",
		Background: "#000000",
		Surface:    "#000000",
		Border:     "#808080",
		Accent:     "#FFFFFF",
		Secondary:  "#FFFFFF",
		Healthy:    "#E5E5E5",
		Warning:    "#D4D4D4",
		Critical:   "#FFFFFF",
		Foreground: "#F5F5F5",
		Muted:      "#A3A3A3",
	}
}

// BuiltinNames lists all built-in theme names.
func BuiltinNames() []string {
	return []string{"cyberpunk", "minimal", "light", "mono"}
}

// DetectProfile detects terminal color capability while honoring NO_COLOR and --no-color.
func DetectProfile(noColor bool, out io.Writer) colorprofile.Profile {
	if noColor || os.Getenv("NO_COLOR") != "" || strings.EqualFold(os.Getenv("TERM"), "dumb") {
		return colorprofile.NoTTY
	}
	if out == nil {
		out = os.Stdout
	}
	p := colorprofile.Detect(out, os.Environ())
	if p == colorprofile.NoTTY {
		return colorprofile.NoTTY
	}
	return p
}

// Resolve builds a Theme from name, optional custom TOML tokens, color capability, and ASCII flag.
func Resolve(name string, custom map[string]config.ThemeTokens, noColor bool, ascii bool, out io.Writer) (*Theme, error) {
	norm := strings.ToLower(strings.TrimSpace(name))
	if norm == "" {
		norm = "cyberpunk"
	}

	var tok config.ThemeTokens
	switch norm {
	case "cyberpunk":
		tok = CyberpunkTokens()
	case "minimal":
		tok = MinimalTokens()
	case "light":
		tok = LightTokens()
	case "mono":
		tok = MonoTokens()
	default:
		found, ok := custom[name]
		if !ok {
			found, ok = custom[norm]
		}
		if !ok {
			return nil, fmt.Errorf("unknown theme %q (built-in: cyberpunk, minimal, light, mono)", name)
		}
		tok = mergeTokens(CyberpunkTokens(), found)
		tok.Name = norm
	}

	profile := DetectProfile(noColor, out)
	effectiveNoColor := noColor || os.Getenv("NO_COLOR") != "" || profile == colorprofile.NoTTY || profile == colorprofile.Ascii

	pal := tokensToPalette(tok, norm == "light")
	glyphs := buildGlyphs(ascii)
	styles := buildStyles(pal, glyphs, effectiveNoColor || norm == "mono")

	return &Theme{
		Name:    tok.Name,
		Palette: pal,
		Glyphs:  glyphs,
		Profile: profile,
		NoColor: effectiveNoColor,
		Styles:  styles,
	}, nil
}

func mergeTokens(base, override config.ThemeTokens) config.ThemeTokens {
	if override.Background != "" {
		base.Background = override.Background
	}
	if override.Surface != "" {
		base.Surface = override.Surface
	}
	if override.Border != "" {
		base.Border = override.Border
	}
	if override.Accent != "" {
		base.Accent = override.Accent
	}
	if override.Secondary != "" {
		base.Secondary = override.Secondary
	}
	if override.Healthy != "" {
		base.Healthy = override.Healthy
	}
	if override.Warning != "" {
		base.Warning = override.Warning
	}
	if override.Critical != "" {
		base.Critical = override.Critical
	}
	if override.Foreground != "" {
		base.Foreground = override.Foreground
	}
	if override.Muted != "" {
		base.Muted = override.Muted
	}
	return base
}

func tokensToPalette(tok config.ThemeTokens, isLight bool) Palette {
	return Palette{
		Name:       tok.Name,
		Background: lipgloss.Color(tok.Background),
		Surface:    lipgloss.Color(tok.Surface),
		Border:     lipgloss.Color(tok.Border),
		Accent:     lipgloss.Color(tok.Accent),
		Secondary:  lipgloss.Color(tok.Secondary),
		Healthy:    lipgloss.Color(tok.Healthy),
		Warning:    lipgloss.Color(tok.Warning),
		Critical:   lipgloss.Color(tok.Critical),
		Foreground: lipgloss.Color(tok.Foreground),
		Muted:      lipgloss.Color(tok.Muted),
		IsLight:    isLight,
	}
}

func buildGlyphs(ascii bool) Glyphs {
	if ascii {
		return Glyphs{
			ASCII:      true,
			Spark:      []rune("._-=+*#%"),
			BarFull:    "#",
			BarEmpty:   "-",
			Border:     lipgloss.ASCIIBorder(),
			Bullet:     "*",
			RecDot:     "[REC]",
			PauseMark:  "[PAUSE]",
			Separator:  "-",
			PlotHoriz:  '-',
			PlotVert:   '|',
			PlotTL:     '+',
			PlotTR:     '+',
			PlotBL:     '+',
			PlotBR:     '+',
			AxisTee:    '+',
			AxisCorner: '+',
		}
	}
	return Glyphs{
		ASCII:      false,
		Spark:      []rune("▁▂▃▄▅▆▇█"),
		BarFull:    "█",
		BarEmpty:   "░",
		Border:     lipgloss.NormalBorder(),
		Bullet:     "•",
		RecDot:     "● REC",
		PauseMark:  "‖ PAUSED",
		Separator:  "─",
		PlotHoriz:  '─',
		PlotVert:   '│',
		PlotTL:     '╭',
		PlotTR:     '╮',
		PlotBL:     '╰',
		PlotBR:     '╯',
		AxisTee:    '┤',
		AxisCorner: '└',
	}
}

func buildStyles(p Palette, g Glyphs, noColor bool) Styles {
	if noColor {
		return Styles{
			AppFrame:     lipgloss.NewStyle(),
			Header:       lipgloss.NewStyle(),
			HeaderMode:   lipgloss.NewStyle(),
			Wordmark:     lipgloss.NewStyle(),
			SectionTitle: lipgloss.NewStyle(),
			Panel:        lipgloss.NewStyle().Border(g.Border),
			PanelFocused: lipgloss.NewStyle().Border(g.Border),
			ValuePrimary: lipgloss.NewStyle(),
			ValueMuted:   lipgloss.NewStyle(),
			Label:        lipgloss.NewStyle(),
			Healthy:      lipgloss.NewStyle(),
			Warning:      lipgloss.NewStyle(),
			Critical:     lipgloss.NewStyle(),
			Accent:       lipgloss.NewStyle(),
			Secondary:    lipgloss.NewStyle(),
			RecBadge:     lipgloss.NewStyle(),
			PauseBadge:   lipgloss.NewStyle(),
			DemoBadge:    lipgloss.NewStyle(),
			Footer:       lipgloss.NewStyle(),
			KeyCap:       lipgloss.NewStyle(),
			KeyDesc:      lipgloss.NewStyle(),
			ModalBox:     lipgloss.NewStyle().Border(g.Border).Padding(1, 2),
		}
	}

	return Styles{
		AppFrame:     lipgloss.NewStyle().Foreground(p.Foreground),
		Header:       lipgloss.NewStyle().Foreground(p.Foreground),
		HeaderMode:   lipgloss.NewStyle().Foreground(p.Secondary).Bold(true),
		Wordmark:     lipgloss.NewStyle().Foreground(p.Accent).Bold(true),
		SectionTitle: lipgloss.NewStyle().Foreground(p.Muted).Bold(true),
		Panel:        lipgloss.NewStyle().Border(g.Border).BorderForeground(p.Border).Foreground(p.Foreground),
		PanelFocused: lipgloss.NewStyle().Border(g.Border).BorderForeground(p.Secondary).Foreground(p.Foreground),
		ValuePrimary: lipgloss.NewStyle().Foreground(p.Foreground).Bold(true),
		ValueMuted:   lipgloss.NewStyle().Foreground(p.Muted),
		Label:        lipgloss.NewStyle().Foreground(p.Muted),
		Healthy:      lipgloss.NewStyle().Foreground(p.Healthy).Bold(true),
		Warning:      lipgloss.NewStyle().Foreground(p.Warning).Bold(true),
		Critical:     lipgloss.NewStyle().Foreground(p.Critical).Bold(true),
		Accent:       lipgloss.NewStyle().Foreground(p.Accent),
		Secondary:    lipgloss.NewStyle().Foreground(p.Secondary).Bold(true),
		RecBadge:     lipgloss.NewStyle().Foreground(p.Critical).Bold(true),
		PauseBadge:   lipgloss.NewStyle().Foreground(p.Warning).Bold(true),
		DemoBadge:    lipgloss.NewStyle().Foreground(p.Secondary).Bold(true),
		Footer:       lipgloss.NewStyle().Foreground(p.Muted),
		KeyCap:       lipgloss.NewStyle().Foreground(p.Secondary).Bold(true),
		KeyDesc:      lipgloss.NewStyle().Foreground(p.Muted),
		ModalBox:     lipgloss.NewStyle().Border(g.Border).BorderForeground(p.Accent).Background(p.Surface).Foreground(p.Foreground).Padding(1, 2),
	}
}

// Downsample renders s downsampled to the active color profile (stripping ANSI when NoColor is set).
func (t *Theme) Downsample(s string) string {
	if t == nil {
		return s
	}
	if t.NoColor {
		return ansi.Strip(s)
	}
	var buf strings.Builder
	w := colorprofile.Writer{Forward: &buf, Profile: t.Profile}
	_, _ = w.WriteString(s)
	return buf.String()
}
