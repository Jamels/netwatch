package cli

import (
	"errors"
	"os"

	"github.com/charmbracelet/x/term"

	diagcli "github.com/Jamels/netwatch/internal/diagnose/cli"
	"github.com/Jamels/netwatch/internal/privacy"
	"github.com/Jamels/netwatch/internal/storage"
)

const (
	ExitOK          = 0
	ExitError       = 1
	ExitUsage       = 2
	ExitNotFound    = 3
	ExitPermission  = 4
	ExitFileExists  = 5
	ExitInterrupted = 130
)

// CLIError attaches a deterministic process exit code to an error.
type CLIError struct {
	Code int
	Err  error
}

func (e *CLIError) Error() string {
	if e.Err == nil {
		return ""
	}
	return e.Err.Error()
}

func (e *CLIError) Unwrap() error { return e.Err }

func withCode(code int, err error) error {
	if err == nil {
		return nil
	}
	return &CLIError{Code: code, Err: err}
}

// ExitCode maps returned command errors to documented CLI exit codes.
func ExitCode(err error) int {
	if err == nil {
		return ExitOK
	}
	if code, ok := diagcli.ExitCode(err); ok {
		return code
	}
	var ce *CLIError
	if errors.As(err, &ce) && ce.Code != 0 {
		return ce.Code
	}
	if errors.Is(err, storage.ErrSessionNotFound) {
		return ExitNotFound
	}
	if errors.Is(err, privacy.ErrFileExists) {
		return ExitFileExists
	}
	if errors.Is(err, os.ErrPermission) {
		return ExitPermission
	}
	return ExitError
}

func isTTY(f *os.File) bool {
	if f == nil {
		return false
	}
	return term.IsTerminal(f.Fd())
}
