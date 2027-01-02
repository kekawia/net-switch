//go:build !windows

package flows

import (
	"syscall"
	"testing"
)

// Routers refuse IPv6 torrent peers this way, one destination at a time.
func TestProhibitedDestinationIsNotTheLinesFault(t *testing.T) {
	if got := classifyDialFault(dialError(syscall.EACCES)); got != faultUnreachable {
		t.Fatalf("%d, want %d", got, faultUnreachable)
	}
}
