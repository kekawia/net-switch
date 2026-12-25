package lifecycle

import (
	"fmt"
	"slices"
	"time"
)

// The engine's self-test asks two things every second: a packet through the
// card and back, and a private question to the forwarding process. selfTest
// judges one of the two by when its numbered answers come back.
//
// An answer counts within answerInTime, so an engine that only half works is
// still ended. A later one counts if this PC was overloaded while it was on
// its way: on 2026-11-23, 12-09 and 12-24 the engine was only waiting for a
// processor, and ending it cut every connection and put a cold start on top
// of the load. An engine that owes an answer for answerLimit is ended either
// way, so a hung one leaves the PC with working internet within 28 seconds.
const (
	answerInTime = 3 * time.Second
	answerLimit  = 18 * time.Second
	overloaded   = 0.9 // of all processor time in use
)

// question is one test on its way. asked is the watch's own time (awakeTime).
type question struct {
	number uint64
	asked  time.Duration
	load   processorTime
}

type selfTest struct {
	open []question // not answered yet, oldest first
	owed question   // the oldest one asked since the last answer that counted; number 0 if none

	// For the log: the misses since the last answer that counted, and the
	// slowest answer since the last health line.
	answered   bool
	newest     time.Duration // when the newest answered question was asked
	late, lost int
	slowest    time.Duration
}

func (t *selfTest) ask(q question) {
	t.open = append(t.open, q)
	if t.owed.number == 0 {
		t.owed = q
	}
}

// answer takes the answer to one question. It reports whether the answer
// counts, and how many tests are now known to be missed. Answers keep their
// order, so older questions still open were lost, and one lost packet costs
// nothing. An answer to a question that is not open proves nothing: it is from
// before routing restarted.
func (t *selfTest) answer(number uint64, at time.Duration, load func() processorTime) (counts bool, missed int) {
	i := slices.IndexFunc(t.open, func(q question) bool { return q.number == number })
	if i < 0 {
		return false, 0
	}
	q := t.open[i]
	t.open = t.open[i+1:]
	t.answered, t.newest = true, q.asked
	took := at - q.asked
	t.slowest = max(t.slowest, took)
	if took > answerInTime && q.load.busyUntil(load()) < overloaded {
		t.lost += i
		t.late++
		return false, i + 1
	}
	t.owed, t.late, t.lost = question{}, 0, 0
	if len(t.open) != 0 {
		t.owed = t.open[0]
	}
	return true, i
}

// overdue reports an engine that has owed an answer for answerLimit.
func (t *selfTest) overdue(at time.Duration) bool {
	return t.owed.number != 0 && at-t.owed.asked >= answerLimit
}

// forget drops what was asked of forwarding that is no longer loaded.
func (t *selfTest) forget() { *t = selfTest{slowest: t.slowest} }

// restart gives every open question its full time again, after a standby.
func (t *selfTest) restart(at time.Duration) {
	for i := range t.open {
		t.open[i].asked = at
	}
	t.owed.asked = at
}

// describe tells late answers from lost ones, for the log of an ended engine.
func (t *selfTest) describe(at time.Duration) string {
	newest := "none answered yet"
	if t.answered {
		newest = fmt.Sprintf("newest answered one sent %.1fs ago", (at - t.newest).Seconds())
	}
	return fmt.Sprintf("%s, %d answered too late, %d not answered, slowest answer %.1fs", newest, t.late, t.lost+len(t.open), t.slowest.Seconds())
}

// awakeTime counts the PC's awake time from look to look, at most answerInTime
// at once: a standby we have not been told about yet, or a host that was
// itself stopped, is not time the engine had to answer.
type awakeTime struct {
	seen    time.Time
	counted time.Duration
}

func (a *awakeTime) look(now time.Time) time.Duration {
	if !a.seen.IsZero() {
		a.counted += min(now.Sub(a.seen), answerInTime)
	}
	a.seen = now
	return a.counted
}
