//go:build !windows

package flows

import "syscall"

var (
	errnoRefused     = []error{syscall.ECONNREFUSED}
	errnoUnreachable = []error{syscall.EHOSTUNREACH, syscall.ENETUNREACH, syscall.EACCES}
	errnoTimeout     = []error{syscall.ETIMEDOUT}
)
