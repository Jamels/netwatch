//go:build linux

package detect

import (
	"github.com/Jamels/netwatch/internal/platform"
	"github.com/Jamels/netwatch/internal/platform/linux"
)

func newPlatformProvider() platform.Provider {
	return linux.NewProvider()
}
