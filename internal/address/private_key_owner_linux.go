//go:build linux

package address

import (
	"fmt"
	"os"
	"syscall"
)

func validatePrivateKeyOwner(info os.FileInfo) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("file ownership could not be verified")
	}
	if stat.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("file is owned by UID %d, not the service UID %d", stat.Uid, os.Geteuid())
	}
	return nil
}
