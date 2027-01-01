package tui

import (
	"bytes"
	"io"
	"os"
	"strconv"

	"github.com/charmbracelet/x/ansi"
)

func terminalOutput(file *os.File) io.Writer {
	version, err := strconv.Atoi(os.Getenv("KONSOLE_VERSION"))
	if err == nil && version/100 == 2112 {
		return legacyKonsoleOutput{file}
	}
	return file
}

type legacyKonsoleOutput struct{ *os.File }

func (out legacyKonsoleOutput) Write(p []byte) (int, error) {
	// Konsole 21.12 prints the trailing p of each of these DECRQM requests.
	filtered := bytes.ReplaceAll(p, []byte(ansi.RequestModeSynchronizedOutput), nil)
	filtered = bytes.ReplaceAll(filtered, []byte(ansi.RequestModeUnicodeCore), nil)
	_, err := out.File.Write(filtered)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}
