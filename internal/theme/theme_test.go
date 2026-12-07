package theme

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Jamels/netwatch/internal/config"
)

func TestResolveBuiltinAndCustomThemes(t *testing.T) {
	for _, name := range BuiltinNames() {
		th, err := Resolve(name, nil, false, false, &bytes.Buffer{})
		if err != nil {
			t.Fatalf("failed resolving builtin theme %q: %v", name, err)
		}
		if th.Palette.Accent == nil || th.Palette.Foreground == nil {
			t.Fatalf("theme %q missing required colors", name)
		}
	}

	custom := map[string]config.ThemeTokens{
		"amber": {
			Accent: "#FFB020",
		},
	}
	th, err := Resolve("amber", custom, false, true, &bytes.Buffer{})
	if err != nil {
		t.Fatalf("failed resolving custom theme: %v", err)
	}
	if !th.Glyphs.ASCII || th.Glyphs.BarFull != "#" {
		t.Fatalf("expected ASCII glyphs, got %+v", th.Glyphs)
	}

	if _, err := Resolve("does-not-exist", nil, false, false, &bytes.Buffer{}); err == nil {
		t.Fatal("expected error for unknown theme")
	}
}

func TestNoColorStripsANSI(t *testing.T) {
	th, err := Resolve("cyberpunk", nil, true, true, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if !th.NoColor {
		t.Fatal("expected NoColor true")
	}
	rendered := th.Styles.Wordmark.Render("NETWATCH")
	downsampled := th.Downsample(rendered)
	if strings.Contains(downsampled, "\x1b") {
		t.Fatalf("expected zero ANSI escapes in noColor mode, got %q", downsampled)
	}
}

func TestCyberpunkExactTokens(t *testing.T) {
	tok := CyberpunkTokens()
	if tok.Background != "#090D12" ||
		tok.Surface != "#111820" ||
		tok.Border != "#263440" ||
		tok.Accent != "#00E5FF" ||
		tok.Secondary != "#FFCC00" ||
		tok.Healthy != "#39FF88" ||
		tok.Warning != "#FFB020" ||
		tok.Critical != "#FF4057" ||
		tok.Foreground != "#E2E8F0" ||
		tok.Muted != "#94A3B8" {
		t.Fatalf("cyberpunk tokens mismatch: %+v", tok)
	}
}

func TestDefaultThemeIsMinimalAndASCIISafe(t *testing.T) {
	th, err := Resolve("", nil, false, false, &bytes.Buffer{})
	if err != nil {
		t.Fatalf("Resolve empty theme failed: %v", err)
	}
	if th.Name != "minimal" {
		t.Fatalf("expected default theme 'minimal', got %q", th.Name)
	}

	thASCII, err := Resolve("", nil, true, true, &bytes.Buffer{})
	if err != nil {
		t.Fatalf("Resolve ascii theme failed: %v", err)
	}
	for _, s := range []string{thASCII.Glyphs.BarFull, thASCII.Glyphs.BarEmpty, thASCII.Glyphs.Bullet, thASCII.Glyphs.RecDot, thASCII.Glyphs.PauseMark, thASCII.Glyphs.Separator} {
		for _, r := range s {
			if r > 127 {
				t.Fatalf("non-ASCII rune %q leaked into ASCII glyph %q", r, s)
			}
		}
	}
}

