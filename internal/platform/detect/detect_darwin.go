//go:build darwin

package detect

import (
	"github.com/Jamels/netwatch/internal/platform"
	"github.com/Jamels/netwatch/internal/platform/darwin"
)

func newPlatformProvider() platform.Provider {
	return darwin.NewProvider()
}
