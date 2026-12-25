package lifecycle_test

import (
	"os/exec"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

// leftoverTimeCommand gives a program only the processor time nobody else wants.
func leftoverTimeCommand(exe string, args ...string) *exec.Cmd {
	cmd := exec.Command(exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.IDLE_PRIORITY_CLASS}
	return cmd
}

// nativeRaised: turning routing on or off runs the forwarding child above
// normal, so a busy PC does not hold it up. Carrying traffic it is at normal
// like the apps, unless the PC keeps it from its work; raised for good, it once
// cost a quarter of their speed.
func nativeRaised(t *testing.T, pid uint32) bool {
	t.Helper()
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	class, err := windows.GetPriorityClass(h)
	if err != nil || class != windows.ABOVE_NORMAL_PRIORITY_CLASS && class != windows.NORMAL_PRIORITY_CLASS {
		t.Fatalf("the forwarding child has priority class %#x (%v)", class, err)
	}
	return class == windows.ABOVE_NORMAL_PRIORITY_CLASS
}
