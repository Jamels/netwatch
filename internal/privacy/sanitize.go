package privacy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
)

const (
	OwnerFilePerm os.FileMode = 0o600
	OwnerDirPerm  os.FileMode = 0o700
)

var (
	// Matches ANSI CSI sequences, OSC sequences (ST or BEL terminated), and single ESC Fe/Fp sequences.
	ansiSequenceRegexp = regexp.MustCompile(`\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])`)
	c1ControlRegexp    = regexp.MustCompile(`[\x80-\x9f]`)
)

// SanitizeTerminal strips ANSI escape sequences, C0/C1 control characters,
// and Unicode directional override characters to prevent terminal escape injection.
func SanitizeTerminal(s string) string {
	if s == "" {
		return ""
	}
	clean := ansiSequenceRegexp.ReplaceAllString(s, "")
	clean = c1ControlRegexp.ReplaceAllString(clean, "")

	var b strings.Builder
	b.Grow(len(clean))
	for _, r := range clean {
		if isBidiControl(r) {
			continue
		}
		if r == '\n' || r == '\r' || r == '\t' {
			b.WriteByte(' ')
			continue
		}
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func isBidiControl(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x200E || r == 0x200F
}

// SanitizeMarkdown neutralizes terminal control characters, line breaks, and Markdown
// structural tokens so untrusted strings (SSIDs, interfaces, labels) cannot inject
// headings, tables, links, or HTML into generated Markdown reports.
func SanitizeMarkdown(s string) string {
	clean := SanitizeTerminal(s)
	if clean == "" {
		return ""
	}
	replacer := strings.NewReplacer(
		`\`, `\\`,
		"`", "\\`",
		`|`, `\|`,
		`<`, `\<`,
		`>`, `\>`,
		`[`, `\[`,
		`]`, `\]`,
	)
	out := replacer.Replace(clean)
	// Prevent leading heading/list marker interpretation if placed at line start.
	if strings.HasPrefix(out, "#") {
		out = `\` + out
	}
	return out
}

// SanitizeCSVCell guards against spreadsheet formula injection (=, +, -, @, tab, CR)
// in addition to stripping terminal escape/control sequences.
func SanitizeCSVCell(s string) string {
	clean := SanitizeTerminal(s)
	if clean == "" {
		return ""
	}
	// Negative numbers such as "-48" or "-48.5" are valid numeric values, not formulas,
	// so only prefix formula-triggering non-numeric strings starting with = + @ or -<alpha/punct>.
	first := clean[0]
	if first == '=' || first == '+' || first == '@' {
		return "'" + clean
	}
	if first == '-' && len(clean) > 1 && (clean[1] < '0' || clean[1] > '9') {
		return "'" + clean
	}
	return clean
}

// SanitizeFilename produces a safe single-segment filename with path traversal removed.
func SanitizeFilename(s string) string {
	clean := SanitizeTerminal(s)
	clean = strings.ReplaceAll(clean, "/", "_")
	clean = strings.ReplaceAll(clean, `\`, "_")
	clean = strings.ReplaceAll(clean, "..", "_")

	var b strings.Builder
	for _, r := range clean {
		switch {
		case r >= 'a' && r <= 'z',
			r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9',
			r == '-', r == '_', r == '.':
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('-')
		default:
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "._-")
	if out == "" {
		return "netwatch-export"
	}
	if len(out) > 80 {
		out = out[:80]
	}
	return out
}

var ErrFileExists = errors.New("output path already exists")

// ValidateOutputPath checks path hygiene and enforces overwrite protection when force is false.
func ValidateOutputPath(path string, force bool) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", errors.New("output path cannot be empty")
	}
	if strings.ContainsRune(path, '\x00') {
		return "", errors.New("output path contains null byte")
	}
	cleaned := filepath.Clean(path)
	if _, err := os.Stat(cleaned); err == nil {
		if !force {
			return cleaned, fmt.Errorf("%w: %s (pass --force to overwrite)", ErrFileExists, cleaned)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return cleaned, err
	}
	return cleaned, nil
}
