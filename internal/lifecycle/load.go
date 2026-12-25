package lifecycle

import (
	"fmt"
	"time"
)

// processorTime is how long this PC's processors have been idle since it
// started, out of how long in all. One reading costs microseconds and says
// nothing; how busy the PC was is the difference between two.
type processorTime struct{ idle, total uint64 }

// busyUntil is the share of processor time in use between two readings, from
// 0 to 1. Without a later reading it is 0: nothing says the PC was busy.
func (t processorTime) busyUntil(later processorTime) float64 {
	if later.total <= t.total {
		return 0
	}
	idle := float64(later.idle) - float64(t.idle) // Linux's can step back a little
	return max(0, min(1, 1-idle/float64(later.total-t.total)))
}

// loadSince describes how busy the PC has been since an earlier reading, for
// logs written when a deadline is missed. Microsoft added the same readings to
// SQL Server's lease-timeout logs, since a starved PC and a dead peer look
// alike from inside a timeout.
func loadSince(earlier processorTime) string {
	return fmt.Sprintf("cpu %.0f%%, %s", 100*earlier.busyUntil(readProcessorTime()), memoryLoad())
}

// systemLoad is loadSince over the next quarter second.
func systemLoad() string {
	now := readProcessorTime()
	time.Sleep(250 * time.Millisecond)
	return loadSince(now)
}
