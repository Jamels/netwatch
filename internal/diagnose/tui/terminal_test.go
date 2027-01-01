package tui

import (
	"bytes"
	"io"
	"os"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

func TestLegacyKonsoleDoesNotReceiveDECRQM(t *testing.T) {
	for _, version := range []string{"211203", "", "240802"} {
		t.Setenv("KONSOLE_VERSION", version)
		read, write, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { read.Close(); write.Close() })
		w := terminalOutput(write)
		frame := []byte("before" + ansi.RequestModeSynchronizedOutput +
			ansi.RequestModeUnicodeCore + ansi.RequestBackgroundColor + "after")
		want := frame
		if version == "211203" {
			want = []byte("before" + ansi.RequestBackgroundColor + "after")
		}
		n, err := w.Write(frame)
		write.Close()
		got, readErr := io.ReadAll(read)
		if n != len(frame) || err != nil || readErr != nil || !bytes.Equal(got, want) {
			t.Errorf("KONSOLE_VERSION=%q wrote %q (%d, %v); want %q", version, got, n, err, want)
		}
	}
}
