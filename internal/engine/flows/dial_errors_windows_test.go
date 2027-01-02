package flows

import (
	"testing"

	"golang.org/x/sys/windows"
)

// A VPN's kill switch refuses every dial of a line.
func TestBlockedLineIsTheLinesFault(t *testing.T) {
	if got := classifyDialFault(dialError(windows.WSAEACCES)); got != faultLine {
		t.Fatalf("%d, want %d", got, faultLine)
	}
}
