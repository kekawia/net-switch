package control

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/apps"
	"github.com/kekawia/net-switch/internal/control/engine"
)

func waitingFlow(id string, start time.Time, host string, tcp bool, down float64) engine.Connection {
	return engine.Connection{Connection: apps.Connection{ID: id, Start: start.Format(time.RFC3339Nano), Download: down, Chains: []string{"line-a1"}}, Host: host, TCP: tcp}
}

func TestWaitingLinesFollowAnswers(t *testing.T) {
	c, _, clock, _ := testCore(t, map[string]any{"lines": testLines()})
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	origin := clock.Now()
	at := func(ms int) time.Time { return origin.Add(time.Duration(ms) * time.Millisecond) }
	c.lanes["a1"].passedAt = at(-10000).UnixMilli() // before every flow below
	check := func(name string, nowMS int, conns []engine.Connection, want bool) {
		t.Helper()
		clock.at = at(nowMS)
		c.mu.Lock()
		got := c.waitingLinesLocked(conns, c.now())["a1"]
		c.mu.Unlock()
		if got != want {
			since := "none"
			if s := c.lanes["a1"].waitingSince; s != nil {
				since = (time.Duration(*s-origin.UnixMilli()) * time.Millisecond).String()
			}
			t.Fatalf("%s: waiting %v, want %v (since %s)", name, got, want, since)
		}
	}
	older := waitingFlow("old", at(-5000), "192.0.2.9", true, 10)
	check("young wait", 1000, []engine.Connection{older, waitingFlow("a", at(0), "", true, 0)}, false)
	// The app gave up on its first try and retried: the wait spans both.
	check("retry keeps waiting", 1600, []engine.Connection{older, waitingFlow("b", at(1200), "", true, 0)}, true)
	// A UDP flow is established before any answer, so it proves nothing.
	check("unanswered UDP", 2000, []engine.Connection{older, waitingFlow("dns", at(1800), "192.0.2.53", false, 0), waitingFlow("b", at(1200), "", true, 0)}, true)
	check("no observation keeps the wait", 2500, nil, false)
	if c.lanes["a1"].waitingSince == nil || *c.lanes["a1"].waitingSince != at(0).UnixMilli() {
		t.Fatal("a missing observation reset the wait", c.lanes["a1"].waitingSince)
	}
	// A newer connection reached its server: the line works.
	check("newer TCP answer", 3000, []engine.Connection{waitingFlow("b", at(1200), "", true, 0), waitingFlow("c", at(2500), "192.0.2.10", true, 0)}, false)
	if c.lanes["a1"].waitingSince != nil {
		t.Fatal("an answer after the wait left it running")
	}
	check("answered UDP ends a later wait", 5000, []engine.Connection{waitingFlow("d", at(3100), "", true, 0), waitingFlow("dns", at(3200), "192.0.2.53", false, 40)}, false)
	// A flow with bytes is not connecting, whatever its host field says.
	check("flow carrying bytes", 9000, []engine.Connection{waitingFlow("busy", at(3500), "", true, 1e6)}, false)
	check("gap resets", 9500, []engine.Connection{}, false)
	if c.lanes["a1"].waitingSince != nil {
		t.Fatal("a snapshot with no waiting flow left the wait running")
	}
	// A check that passed after the wait began explains it: that server, not
	// the line, is slow.
	c.lanes["a1"].passedAt = at(10500).UnixMilli()
	check("passed check", 12000, []engine.Connection{waitingFlow("e", at(10000), "", true, 0)}, false)
	check("wait after the passed check", 13000, []engine.Connection{waitingFlow("e", at(10000), "", true, 0), waitingFlow("f", at(11000), "", true, 0)}, true)
}

// While apps wait on a silent line, the three failed full checks that mark it
// down run side by side, started two seconds apart, without a quick check and
// without letting older traffic stand in for one.
func TestWaitingAppsConfirmAFailureSideBySide(t *testing.T) {
	c, e, clock, _ := testCore(t, map[string]any{"lines": testLines()})
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	var pending []func()
	c.op.Background = func(f func()) { pending = append(pending, f) }
	// A full round asks its two operators from two goroutines at once.
	var mu sync.Mutex
	var requests []engine.ProbeRequest
	e.probe = func(r engine.ProbeRequest) engine.ProbeResult {
		mu.Lock()
		defer mu.Unlock()
		requests = append(requests, r)
		return engine.ProbeResult{Outcome: engine.LineFailed}
	}
	origin := clock.Now()
	c.lanes["a1"].probeAt = ptr(c.now())
	c.lanes["b2"].probeAt = ptr(c.now())
	conns := []engine.Connection{
		waitingFlow("one", origin.Add(-5*time.Second), "one.example", true, 10),
		{Connection: apps.Connection{ID: "two", Start: origin.Add(-5 * time.Second).Format(time.RFC3339Nano), Download: 10, Chains: []string{"line-a1"}}, Host: "two.example", TCP: true},
		// Starts just after the checks Start ran passed.
		waitingFlow("stuck", origin.Add(100*time.Millisecond), "", true, 0),
	}
	var started []int64
	for second := 1; second <= 10; second++ {
		clock.advance(1000)
		before := len(pending)
		c.scheduleProbes(context.Background(), conns)
		for range len(pending) - before {
			started = append(started, c.now()-origin.UnixMilli())
		}
	}
	if len(started) != 3 || started[0] != 2000 || started[1] != 4000 || started[2] != 6000 {
		t.Fatalf("confirming checks started at %v ms, want 2000, 4000, 6000", started)
	}
	if len(c.evidence["a1"]) < 2 {
		t.Fatal("the test needs evidence that could have stood in for a check")
	}
	for _, run := range pending {
		run()
	}
	if len(requests) != 6 {
		t.Fatalf("expected three full rounds of two operators, got %d checks", len(requests))
	}
	for i, r := range requests {
		if r.Quick || r.Line != "a1" {
			t.Fatalf("check %d: %+v", i, r)
		}
		if i%2 == 1 && requests[i-1].Target == r.Target {
			t.Fatalf("round %d asked one operator twice: %s", i/2, r.Target)
		}
	}
	l := c.lanes["a1"]
	if !l.health.Offline || l.health.ProbeFails != 3 || l.confirming != 0 {
		t.Fatalf("three failed rounds left the line %+v (confirming %d)", l.health, l.confirming)
	}
}

// A round that started earlier but failed later cannot undo a newer round
// that passed, and the pass explains the wait it saw.
func TestOlderFailedRoundCannotUndoANewerPass(t *testing.T) {
	c, e, clock, _ := testCore(t, map[string]any{"lines": testLines()})
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	var pending []func()
	c.op.Background = func(f func()) { pending = append(pending, f) }
	answer := engine.LineFailed
	e.probe = func(engine.ProbeRequest) engine.ProbeResult { return engine.ProbeResult{Outcome: answer} }
	origin := clock.Now()
	c.lanes["a1"].probeAt = ptr(c.now())
	c.lanes["b2"].probeAt = ptr(c.now())
	conns := []engine.Connection{waitingFlow("stuck", origin.Add(100*time.Millisecond), "", true, 0)}
	for second := 1; second <= 4; second++ {
		clock.advance(1000)
		c.scheduleProbes(context.Background(), conns)
	}
	if len(pending) != 2 {
		t.Fatalf("expected two rounds in flight, got %d", len(pending))
	}
	answer = engine.OK
	pending[1]()
	answer = engine.LineFailed
	pending[0]()
	l := c.lanes["a1"]
	if l.health.ProbeFails != 0 || l.health.Offline || l.passedAt != c.now() {
		t.Fatalf("an older failure counted after a newer pass: %+v", l.health)
	}
	clock.advance(1000)
	c.scheduleProbes(context.Background(), conns)
	if len(pending) != 2 || l.waitingSince != nil {
		t.Fatal("a wait the passed check explained started another check")
	}
}
