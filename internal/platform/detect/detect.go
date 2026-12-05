package detect

import "github.com/Jamels/netwatch/internal/platform"

// NewProvider returns the native platform.Provider for the current OS.
func NewProvider() platform.Provider {
	return newPlatformProvider()
}
