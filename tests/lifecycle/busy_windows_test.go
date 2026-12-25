package lifecycle_test

import (
	"os/exec"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// leftoverTimeCommand gives a program only the processor time nobody else wants.
func leftoverTimeCommand(exe string, args ...string) *exec.Cmd {
	cmd := exec.Command(exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.IDLE_PRIORITY_CLASS}
	return cmd
}

// waitNativePriority: turning routing on or off runs the forwarding child above
// normal, so a busy PC does not hold it up. Carrying traffic it is at normal
// like the apps, unless the PC keeps it from its work; raised for good, it once
// cost a quarter of their speed. The host sees a change at its next question,
// and that a busy PC has time again ten seconds after that.
func waitNativePriority(t *testing.T, pid uint32, raised bool) {
	t.Helper()
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	want := uint32(windows.NORMAL_PRIORITY_CLASS)
	if raised {
		want = windows.ABOVE_NORMAL_PRIORITY_CLASS
	}
	wait(t, "the forwarding child's priority", 25*time.Second, func() bool {
		class, err := windows.GetPriorityClass(h)
		if err != nil {
			t.Fatal(err)
		}
		return class == want
	})
}
