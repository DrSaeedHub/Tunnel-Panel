//go:build windows

package monitor

import "syscall"

// wsaConnRefused is WSAECONNREFUSED, the errno Windows reports where Unix
// reports ECONNREFUSED. stdlib syscall defines no name for it: its own
// ECONNREFUSED is an invented value the kernel never returns, which is why the
// comparison must use the number.
const wsaConnRefused = syscall.Errno(10061)

func refusedErrno(errno syscall.Errno) bool {
	return errno == wsaConnRefused
}
