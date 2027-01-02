//go:build !windows

package flows

import "syscall"

// EACCES: a router said that the destination is administratively prohibited, as
// many do for an IPv6 connection nobody in the network asked for.
var (
	errnoRefused     = []error{syscall.ECONNREFUSED}
	errnoUnreachable = []error{syscall.EHOSTUNREACH, syscall.ENETUNREACH, syscall.EACCES}
	errnoTimeout     = []error{syscall.ETIMEDOUT}
)
