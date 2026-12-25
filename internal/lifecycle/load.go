package lifecycle

import (
	"fmt"
	"time"
)

// pcLoad is one reading of how much this PC has had to do since it started.
// Reading it costs microseconds and says nothing by itself; how busy the PC
// was is the difference between two readings.
type pcLoad struct {
	at          time.Time
	idle, total uint64        // of all its processors' time
	waiting     time.Duration // something waited for memory to come back from the disk; Linux only
}

// overloadedUntil reports whether the PC had more to do than it could between
// two readings: nearly all processor time was in use, or half of the time
// something waited for memory. Late self-test answers all had one of the two:
// on Windows every processor was at 100%, and on a Linux PC short of memory,
// with a slow disk, it read 56 to 91%, against 0% while only its processors
// or its disk were busy.
func (l pcLoad) overloadedUntil(later pcLoad) bool {
	return l.busyUntil(later) >= 0.9 || l.waitingUntil(later) >= 0.5
}

// busyUntil is the share of processor time in use between two readings, from
// 0 to 1. Without a later reading it is 0: nothing says the PC was busy.
func (l pcLoad) busyUntil(later pcLoad) float64 {
	if later.total <= l.total {
		return 0
	}
	idle := float64(later.idle) - float64(l.idle) // Linux's can step back a little
	return max(0, min(1, 1-idle/float64(later.total-l.total)))
}

func (l pcLoad) waitingUntil(later pcLoad) float64 {
	passed := later.at.Sub(l.at)
	if passed <= 0 {
		return 0
	}
	return max(0, min(1, float64(later.waiting-l.waiting)/float64(passed)))
}

// loadSince describes how busy the PC has been since an earlier reading, for
// logs written when a deadline is missed. Microsoft added the same readings to
// SQL Server's lease-timeout logs, since a starved PC and a dead peer look
// alike from inside a timeout.
func loadSince(earlier pcLoad) string {
	now := readLoad()
	text := fmt.Sprintf("cpu %.0f%%, ", 100*earlier.busyUntil(now))
	if waiting := earlier.waitingUntil(now); waiting >= 0.01 {
		text += fmt.Sprintf("waiting for memory %.0f%%, ", 100*waiting)
	}
	return text + memoryLoad()
}

// systemLoad is loadSince over the next quarter second.
func systemLoad() string {
	now := readLoad()
	time.Sleep(250 * time.Millisecond)
	return loadSince(now)
}
