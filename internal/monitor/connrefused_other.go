//go:build !windows

package monitor

import "syscall"

// refusedErrno compares the kernel's errno to ECONNREFUSED on the platforms
// that report it under that name.
func refusedErrno(errno syscall.Errno) bool {
	return errno == syscall.ECONNREFUSED
}
