package version

import (
	"fmt"
	"runtime"
)

// Build-time variables populated via -ldflags.
var (
	Version   = "0.1.0-dev"
	Commit    = "none"
	BuildDate = "unknown"
)

const (
	AppName = "NetWatch"
	Tagline = "Know your network."
)

// BuildInfo describes the compiled binary metadata.
type BuildInfo struct {
	App       string `json:"app"`
	Tagline   string `json:"tagline"`
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildDate string `json:"build_date"`
	GoVersion string `json:"go_version"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
}

// Info returns structured build and runtime metadata.
func Info() BuildInfo {
	return BuildInfo{
		App:       AppName,
		Tagline:   Tagline,
		Version:   Version,
		Commit:    Commit,
		BuildDate: BuildDate,
		GoVersion: runtime.Version(),
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
	}
}

// String returns a human-readable single-line version string.
func (b BuildInfo) String() string {
	return fmt.Sprintf("%s %s (%s/%s, commit=%s, built=%s, %s)",
		b.App, b.Version, b.OS, b.Arch, b.Commit, b.BuildDate, b.GoVersion)
}
