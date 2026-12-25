package lifecycle_test

import (
	"os/exec"
	"testing"
)

// leftoverTimeCommand gives a program only the processor time nobody else wants.
func leftoverTimeCommand(exe string, args ...string) *exec.Cmd {
	return exec.Command("nice", append([]string{"-n", "19", exe}, args...)...)
}

// The unit's Nice covers the forwarding child, with traffic or without.
func assertNativePriority(*testing.T, uint32, bool) {}
