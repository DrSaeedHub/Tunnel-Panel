//go:build !linux

package address

import (
	"errors"
	"os"
)

func validatePrivateKeyOwner(os.FileInfo) error {
	return errors.New("private key ownership checks are only supported on Linux")
}
