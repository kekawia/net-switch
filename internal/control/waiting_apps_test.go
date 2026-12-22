package control

import (
	"context"
	"errors"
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
	// The third round began four seconds ago, so one last look follows it.
	if len(requests) != 8 {
		t.Fatalf("expected three full rounds of two operators and a last look, got %d checks", len(requests))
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

// One slow server on a line that is actively downloading does not trigger a
// side-by-side confirming probe storm. Once incoming traffic stops, confirming
// probes start promptly.
func TestBusyDownloadingLineDoesNotStartConfirmStorm(t *testing.T) {
	c, e, clock, _ := testCore(t, map[string]any{"lines": testLines()})
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	var pending []func()
	c.op.Background = func(f func()) { pending = append(pending, f) }
	e.probe = func(engine.ProbeRequest) engine.ProbeResult { return engine.ProbeResult{Outcome: engine.LineFailed} }
	origin := clock.Now()
	c.lanes["a1"].probeAt = ptr(c.now())
	c.lanes["b2"].probeAt = ptr(c.now())
	bytes := 0.0
	for second := 1; second <= 6; second++ {
		clock.advance(1000)
		bytes += 100_000 // 100 KB/s active download on a1
		busy := waitingFlow("dl", origin.Add(-5*time.Second), "cdn.example", true, bytes)
		stuck := waitingFlow("stuck", origin.Add(100*time.Millisecond), "", true, 0)
		c.tracker.Ingest([]apps.Connection{busy.Connection, stuck.Connection}, c.now())
		c.scheduleProbes(context.Background(), []engine.Connection{busy, stuck})
	}
	if len(pending) != 0 {
		t.Fatalf("started %d confirming probes while the line was actively downloading", len(pending))
	}
	// Once incoming traffic stops, the stuck connection triggers confirming rounds.
	for second := 7; second <= 12; second++ {
		clock.advance(1000)
		busy := waitingFlow("dl", origin.Add(-5*time.Second), "cdn.example", true, bytes)
		stuck := waitingFlow("stuck", origin.Add(100*time.Millisecond), "", true, 0)
		c.tracker.Ingest([]apps.Connection{busy.Connection, stuck.Connection}, c.now())
		c.scheduleProbes(context.Background(), []engine.Connection{busy, stuck})
	}
	if len(pending) != 3 {
		t.Fatalf("expected three confirming rounds after traffic stopped, got %d", len(pending))
	}
}

// A timed-out probe does not count against a line that carried >= 16 KB/s
// while the probe was running, even if traffic dipped during the last second,
// or that answered two new hosts while the probe was running. Traffic from
// before the probe started does not excuse a failure.
func TestFailedProbeIgnoresOneSecondDipAndFreshMultiHostTraffic(t *testing.T) {
	t.Run("one-second dip at probe completion", func(t *testing.T) {
		c, e, clock, _ := testCore(t, map[string]any{"lines": testLines()})
		if err := c.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		var pending []func()
		c.op.Background = func(f func()) { pending = append(pending, f) }
		e.probe = func(engine.ProbeRequest) engine.ProbeResult { return engine.ProbeResult{Outcome: engine.LineFailed} }
		c.lanes["b2"].probeAt = ptr(c.now() + 60000)
		// Start a probe at t=15s.
		clock.advance(15000)
		c.scheduleProbes(context.Background(), nil)
		if len(pending) != 1 {
			t.Fatalf("expected 1 probe in flight, got %d", len(pending))
		}
		// Traffic crosses a1 during the probe (t=16..18s), then dips to 0 at t=25s.
		e.connections = []engine.Connection{waitingFlow("dl", clock.Now(), "cdn.example", true, 100_000)}
		clock.advance(1000)
		if err := c.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		e.connections = []engine.Connection{waitingFlow("dl", clock.Now(), "cdn.example", true, 300_000)}
		clock.advance(1000)
		if err := c.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		clock.advance(8000)
		e.connections = []engine.Connection{waitingFlow("dl", clock.Now(), "cdn.example", true, 300_000)}
		if err := c.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		if r := c.tracker.LineRate("a1"); r.Down != 0 || r.Up != 0 {
			t.Fatalf("expected 0 instantaneous rate at completion, got %+v", r)
		}
		pending[0]()
		if c.lanes["a1"].health.ProbeFails != 0 {
			t.Fatalf("failed probe counted despite traffic during the probe: %+v", c.lanes["a1"].health)
		}
		// A later probe with no traffic since it started still counts as a failure.
		clock.advance(15000)
		c.scheduleProbes(context.Background(), nil)
		if len(pending) != 2 {
			t.Fatalf("expected 2nd probe, got %d", len(pending))
		}
		pending[1]()
		if c.lanes["a1"].health.ProbeFails != 1 {
			t.Fatalf("failed probe on a truly quiet line did not count: %+v", c.lanes["a1"].health)
		}
	})

	t.Run("light traffic to two new hosts during the probe", func(t *testing.T) {
		c, e, clock, _ := testCore(t, map[string]any{"lines": testLines()})
		if err := c.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		var pending []func()
		c.op.Background = func(f func()) { pending = append(pending, f) }
		e.probe = func(engine.ProbeRequest) engine.ProbeResult { return engine.ProbeResult{Outcome: engine.LineFailed} }
		c.lanes["b2"].probeAt = ptr(c.now() + 60000)
		clock.advance(15000)
		c.scheduleProbes(context.Background(), nil)
		if len(pending) != 1 {
			t.Fatalf("expected 1 probe in flight, got %d", len(pending))
		}
		clock.advance(3000)
		fresh := []engine.Connection{
			waitingFlow("h1", clock.Now(), "one.example", true, 500),
			waitingFlow("h2", clock.Now(), "two.example", true, 500),
		}
		c.scheduleProbes(context.Background(), fresh)
		pending[0]()
		if c.lanes["a1"].health.ProbeFails != 0 {
			t.Fatalf("failed probe counted despite two new hosts answering during it: %+v", c.lanes["a1"].health)
		}
	})
}

// When real multi-host traffic flows on an offline line while an old probe is
// stuck waiting out its timeout, Net Switch runs a fresh full HTTPS check at
// once and restores the line on that first verified pass (never without a full
// HTTPS pass, so a captive portal still fails).
func TestOfflineLineRecoversFastWithFreshTrafficAndFullHTTPS(t *testing.T) {
	c, e, clock, _ := testCore(t, map[string]any{"lines": testLines()})
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	var pending []func()
	c.op.Background = func(f func()) { pending = append(pending, f) }
	c.lanes["b2"].probeAt = ptr(c.now() + 120000)

	answer := engine.LineFailed
	var mu sync.Mutex
	var sawQuick bool
	e.probe = func(r engine.ProbeRequest) engine.ProbeResult {
		mu.Lock()
		defer mu.Unlock()
		if r.Quick {
			sawQuick = true
		}
		return engine.ProbeResult{Outcome: answer}
	}

	// Drive a1 offline via three failed rounds.
	for i := range 3 {
		if i == 0 {
			clock.advance(15000)
		} else {
			clock.advance(5000)
		}
		c.scheduleProbes(context.Background(), nil)
		pending[len(pending)-1]()
	}
	l := c.lanes["a1"]
	if !l.health.Offline || l.offlineAt == nil {
		t.Fatalf("expected a1 offline with offlineAt set: %+v %v", l.health, l.offlineAt)
	}

	// Start a recovery probe that stays stuck waiting on a dead SYN.
	clock.advance(5000)
	sawQuick = false
	beforeStuck := len(pending)
	c.scheduleProbes(context.Background(), nil)
	if len(pending) != beforeStuck+1 {
		t.Fatalf("expected stuck recovery probe to start")
	}
	stuck := pending[len(pending)-1]

	// Three seconds later, real apps succeed to two distinct hosts over a1.
	clock.advance(3000)
	live := []engine.Connection{
		waitingFlow("r1", clock.Now(), "one.example", true, 500),
		waitingFlow("r2", clock.Now(), "two.example", true, 500),
	}
	c.scheduleProbes(context.Background(), live)
	if len(pending) != beforeStuck+2 {
		t.Fatalf("expected fresh recovery probe alongside stuck one, got %d new probes", len(pending)-beforeStuck)
	}
	fresh := pending[len(pending)-1]

	// Captive portal check: if the fresh full HTTPS check fails, a1 stays offline.
	answer = engine.LineFailed
	fresh()
	if !l.health.Offline {
		t.Fatal("failed full HTTPS check brought offline line back")
	}

	// Now real HTTPS succeeds on a new fresh probe while the old one is still stuck.
	clock.advance(2000)
	live2 := []engine.Connection{
		waitingFlow("r3", clock.Now(), "three.example", true, 500),
		waitingFlow("r4", clock.Now(), "four.example", true, 500),
	}
	c.scheduleProbes(context.Background(), live2)
	if len(pending) != beforeStuck+3 {
		t.Fatalf("expected second fresh recovery probe, got %d", len(pending)-beforeStuck)
	}
	answer = engine.OK
	pending[len(pending)-1]()
	if sawQuick {
		t.Fatal("recovery used a quick check instead of full HTTPS")
	}
	if l.health.Offline {
		t.Fatalf("verified full HTTPS pass + real multi-host traffic did not clear Offline: %+v", l.health)
	}
	// The old stuck probe's late failure cannot undo the newer recovery.
	answer = engine.LineFailed
	stuck()
	if l.health.Offline || l.health.ProbeFails != 0 {
		t.Fatalf("stale recovery probe undid recovery: %+v", l.health)
	}
}

func uploadFlow(id string, start time.Time, host string, tcp bool, up, down float64) engine.Connection {
	return engine.Connection{Connection: apps.Connection{ID: id, Start: start.Format(time.RFC3339Nano), Upload: up, Download: down, Chains: []string{"line-a1"}}, Host: host, TCP: tcp}
}

// Uploading on a slow asymmetric line can starve download ACKs and bloat
// router latency. TCP uploads that keep going (even with 0 download) and
// two-way UDP uploads must not trigger confirming probe storms or false drops,
// including during the 5-second router buffer drain after an upload pauses,
// while blind one-way UDP into a dead line still fails over.
func TestUploadHealthProtectionAndDeadLineFailover(t *testing.T) {
	t.Run("TCP upload with zero download blocks confirm storms and excuses drain timeout", func(t *testing.T) {
		c, e, clock, _ := testCore(t, map[string]any{"lines": testLines()})
		if err := c.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		var pending []func()
		c.op.Background = func(f func()) { pending = append(pending, f) }
		e.probe = func(engine.ProbeRequest) engine.ProbeResult { return engine.ProbeResult{Outcome: engine.LineFailed} }
		origin := clock.Now()
		c.lanes["a1"].probeAt = ptr(c.now())
		c.lanes["b2"].probeAt = ptr(c.now() + 120000)

		// A 10 KB/s TCP upload with 0 download has kept going for three seconds
		// when another app starts to wait: no confirming probes start.
		upBytes := 0.0
		for second := 1; second <= 6; second++ {
			clock.advance(1000)
			upBytes += 10_000
			e.connections = []engine.Connection{uploadFlow("up", origin.Add(-5*time.Second), "upload.example", true, upBytes, 0)}
			if second >= 4 {
				e.connections = append(e.connections, waitingFlow("stuck", origin.Add(3100*time.Millisecond), "", true, 0))
			}
			if err := c.Poll(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
		if len(pending) != 0 {
			t.Fatalf("started %d confirming probes while TCP upload was active", len(pending))
		}

		// Upload stops at t=6s; a periodic probe starts at t=9s (within 5s drain)
		// and times out without counting a failure.
		clock.advance(3000) // t=9s
		c.lanes["a1"].probeAt = ptr(c.now() - 15000)
		e.connections = []engine.Connection{
			uploadFlow("up", origin.Add(-5*time.Second), "upload.example", true, upBytes, 0),
		}
		if err := c.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(pending) != 1 {
			t.Fatalf("expected 1 periodic probe during drain, got %d", len(pending))
		}
		pending[0]()
		if c.lanes["a1"].health.ProbeFails != 0 {
			t.Fatalf("probe timed out during upload drain counted as failure: %+v", c.lanes["a1"].health)
		}

		// Once > 5s pass with no upload, a waiting app triggers 3 confirming
		// probes and fails the dead line over.
		c.lanes["a1"].probeAt = ptr(c.now())
		for second := 10; second <= 18; second++ {
			clock.advance(1000)
			e.connections = []engine.Connection{
				uploadFlow("up", origin.Add(-5*time.Second), "upload.example", true, upBytes, 0),
				waitingFlow("stuck", origin.Add(100*time.Millisecond), "", true, 0),
			}
			if err := c.Poll(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
		if len(pending) < 4 {
			t.Fatalf("expected 3 confirming rounds after upload drain ended, got %d total probes", len(pending))
		}
		for _, run := range pending[1:] {
			run()
		}
		if !c.lanes["a1"].health.Offline {
			t.Fatalf("truly dead line did not fail over after upload stopped: %+v", c.lanes["a1"].health)
		}
	})

	t.Run("blind one-way UDP upload fails over while two-way UDP upload stays protected", func(t *testing.T) {
		c, e, clock, _ := testCore(t, map[string]any{"lines": testLines()})
		if err := c.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		var pending []func()
		c.op.Background = func(f func()) { pending = append(pending, f) }
		e.probe = func(engine.ProbeRequest) engine.ProbeResult { return engine.ProbeResult{Outcome: engine.LineFailed} }
		origin := clock.Now()
		c.lanes["b2"].probeAt = ptr(c.now() + 120000)

		// First: two-way UDP (e.g. QUIC/WebRTC upload with small ACKs back)
		// excuses a failed probe.
		c.lanes["a1"].probeAt = ptr(c.now() - 15000)
		e.connections = []engine.Connection{uploadFlow("quic", origin, "meet.example", false, 0, 0)}
		if err := c.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(pending) != 1 {
			t.Fatalf("expected 1 probe, got %d", len(pending))
		}
		clock.advance(1000)
		e.connections = []engine.Connection{uploadFlow("quic", origin, "meet.example", false, 30_000, 1_000)}
		if err := c.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		pending[0]()
		if c.lanes["a1"].health.ProbeFails != 0 {
			t.Fatalf("two-way UDP upload did not excuse probe timeout: %+v", c.lanes["a1"].health)
		}

		// Second: blind UDP upload with 0 download into a dead line (after
		// drain expires) does NOT excuse a failed probe.
		clock.advance(15000)
		e.connections = []engine.Connection{uploadFlow("game", origin, "game.example", false, 30_000, 0)}
		if err := c.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(pending) != 2 {
			t.Fatalf("expected 2nd probe, got %d", len(pending))
		}
		clock.advance(1000)
		e.connections = []engine.Connection{uploadFlow("game", origin, "game.example", false, 60_000, 0)}
		if err := c.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		pending[1]()
		if c.lanes["a1"].health.ProbeFails != 1 {
			t.Fatalf("blind one-way UDP upload falsely excused a dead line: %+v", c.lanes["a1"].health)
		}
	})

	t.Run("offline line busy with traffic preserves recovery pass without falsely claiming working", func(t *testing.T) {
		c, e, clock, _ := testCore(t, map[string]any{"lines": testLines()})
		if err := c.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		var logs []string
		c.op.Log = func(line string) { logs = append(logs, line) }
		var pending []func()
		c.op.Background = func(f func()) { pending = append(pending, f) }
		c.lanes["b2"].probeAt = ptr(c.now() + 120000)
		e.probe = func(engine.ProbeRequest) engine.ProbeResult { return engine.ProbeResult{Outcome: engine.LineFailed} }

		// Put a1 offline with 1 recovery pass already earned.
		c.mu.Lock()
		c.lanes["a1"].health.Offline = true
		c.lanes["a1"].health.ProbePasses = 1
		c.lanes["a1"].health.Up = ptr(false)
		c.lanes["a1"].probeAt = ptr(c.now() - 10000)
		c.mu.Unlock()

		origin := clock.Now()
		e.connections = []engine.Connection{uploadFlow("up", origin, "upload.example", true, 0, 0)}
		if err := c.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(pending) != 1 {
			t.Fatalf("expected 1 recovery probe, got %d", len(pending))
		}
		for _, sent := range []float64{10_000, 20_000, 30_000} {
			clock.advance(1000)
			e.connections = []engine.Connection{uploadFlow("up", origin, "upload.example", true, sent, 0)}
			if err := c.Poll(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
		pending[0]()
		if c.lanes["a1"].health.ProbePasses != 1 || !c.lanes["a1"].health.Offline {
			t.Fatalf("expected offline line to preserve ProbePasses=1 while carrying upload, got %+v", c.lanes["a1"].health)
		}
		for _, line := range logs {
			if line == "Cable didn't answer an internet test in time, but it is carrying traffic, so it still counts as working" {
				t.Fatalf("logged misleading 'still counts as working' for an already-offline line: %v", logs)
			}
		}

		// A returning AwaitingPass line still counts failed checks so a captive
		// portal cannot auto-clear AwaitingPass via PassWaitMS.
		c.mu.Lock()
		c.lanes["a1"].health.Offline = false
		c.lanes["a1"].health.AwaitingPass = true
		c.lanes["a1"].health.ProbeFails = 0
		c.lanes["a1"].probeAt = ptr(c.now() - 10000)
		c.mu.Unlock()
		clock.advance(1000)
		e.connections = []engine.Connection{uploadFlow("up", origin, "upload.example", true, 40_000, 0)}
		if err := c.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		pending[len(pending)-1]()
		if c.lanes["a1"].health.ProbeFails != 1 {
			t.Fatalf("AwaitingPass line skipped failed check while busy: %+v", c.lanes["a1"].health)
		}
	})
}

// Long-lived connections (started > 30 s ago) that keep receiving download bytes
// from two distinct hosts prove the line is alive and suppress unnecessary probe
// rounds; once bytes stop arriving for > 30 s, probes resume normally.
func TestLongLivedDownloadingConnectionsSuppressProbes(t *testing.T) {
	c, e, clock, _ := testCore(t, map[string]any{"lines": testLines()})
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	calls := 0
	e.probe = func(engine.ProbeRequest) engine.ProbeResult { calls++; return engine.ProbeResult{Outcome: engine.OK} }
	oldStart := clock.Now().Add(-5 * time.Minute)
	c.lanes["b2"].probeAt = ptr(c.now() + 120000)

	// Poll 1: baseline bytes on two 5-minute-old flows.
	c.lanes["a1"].probeAt = ptr(c.now())
	c.scheduleProbes(context.Background(), []engine.Connection{
		waitingFlow("c1", oldStart, "one.example", true, 1000),
		waitingFlow("c2", oldStart, "two.example", true, 2000),
	})
	if calls != 0 {
		t.Fatalf("unexpected probe before interval: %d", calls)
	}

	// 15 s later, both old flows received more bytes -> realPassed suppresses probes.
	clock.advance(15000)
	c.scheduleProbes(context.Background(), []engine.Connection{
		waitingFlow("c1", oldStart, "one.example", true, 5000),
		waitingFlow("c2", oldStart, "two.example", true, 6000),
	})
	if calls != 0 {
		t.Fatalf("long-lived active downloads triggered %d probes", calls)
	}

	// 35 s later with NO further byte progress -> evidence expires and probes resume.
	clock.advance(35000)
	c.scheduleProbes(context.Background(), []engine.Connection{
		waitingFlow("c1", oldStart, "one.example", true, 5000),
		waitingFlow("c2", oldStart, "two.example", true, 6000),
	})
	if calls == 0 {
		t.Fatal("stalled long-lived flows suppressed probes past 30 s")
	}
}

// When a line loses internet while its adapter keeps its address ("no internet"),
// Control closes existing flows on that line once failover is applied so open
// connections move immediately instead of hanging on the dead line.
func TestNoInternetFailoverClosesExistingFlows(t *testing.T) {
	c, e, clock, _ := testCore(t, map[string]any{"lines": testLines()})
	e.ackPoint = 10
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	var closes []engine.CloseRequest
	var closeErr error
	e.beforeClose = func(r engine.CloseRequest) error {
		closes = append(closes, r)
		return closeErr
	}
	conn := engine.Connection{
		Connection: apps.Connection{ID: "stuck-1", Start: clock.Now().Format(time.RFC3339Nano), Chains: []string{"line-b2"}, Download: 500},
		TCP:        true,
	}
	conn.Metadata.ProcessPath = `C:\Apps\Discord.exe`
	e.connections = []engine.Connection{conn}
	if err := c.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Drive b2 offline via 3 failed probes while its adapter stays up ("no internet").
	e.probe = func(r engine.ProbeRequest) engine.ProbeResult {
		if r.Line == "b2" {
			return engine.ProbeResult{Outcome: engine.LineFailed}
		}
		return engine.ProbeResult{Outcome: engine.OK}
	}
	for i := range 3 {
		if i == 0 {
			clock.advance(15000)
		} else {
			clock.advance(5000)
		}
		if err := c.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	// Next poll sees b2 down ("no internet") and closes pre-failover flows on b2 once.
	clock.advance(1000)
	if err := c.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(closes) != 1 || closes[0].Line != "b2" || closes[0].StartedBeforePoint == 0 {
		t.Fatalf("expected one atomic line closure on b2 after no-internet drop, got %+v", closes)
	}
	// Subsequent polls while b2 stays down do not keep closing in a loop.
	clock.advance(1000)
	if err := c.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(closes) != 1 {
		t.Fatalf("closed dead line repeatedly: %+v", closes)
	}

	// If a closure fails and b2 comes back up before retry fires, the pending
	// down-line closure is dropped as undone so it never hits new flows.
	e.probe = func(r engine.ProbeRequest) engine.ProbeResult { return engine.ProbeResult{Outcome: engine.OK} }
	for range 2 {
		clock.advance(5000)
		if err := c.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	clock.advance(1000)
	if err := c.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c.lanes["b2"].health.Up == nil || !*c.lanes["b2"].health.Up {
		t.Fatalf("expected b2 recovered, got %+v", c.lanes["b2"].health)
	}
	closes = nil
	closeErr = errors.New("busy")
	e.probe = func(r engine.ProbeRequest) engine.ProbeResult {
		if r.Line == "b2" {
			return engine.ProbeResult{Outcome: engine.LineFailed}
		}
		return engine.ProbeResult{Outcome: engine.OK}
	}
	for i := range 3 {
		if i == 0 {
			clock.advance(15000)
		} else {
			clock.advance(5000)
		}
		if err := c.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	clock.advance(1000)
	if err := c.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if intents, _ := c.pendingClosures(); len(intents) != 1 || intents[0].Purpose != "down" {
		t.Fatalf("expected 1 pending down closure, got %+v", intents)
	}
	// Fail two retries so backoff reaches 15 s, then recover b2 within 11 s
	// before the next retry fires; finishClosures must drop the intent as undone.
	clock.advance(2000)
	if err := c.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	clock.advance(5000)
	if err := c.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	beforeRecover := len(closes)
	closeErr = nil
	e.probe = func(r engine.ProbeRequest) engine.ProbeResult { return engine.ProbeResult{Outcome: engine.OK} }
	for range 2 {
		clock.advance(5000)
		if err := c.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	clock.advance(1000)
	if err := c.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	clock.advance(60000)
	if err := c.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if intents, _ := c.pendingClosures(); len(intents) != 0 || len(closes) != beforeRecover {
		t.Fatalf("recovered line still ran stale down closure: closes=%d want %d intents=%+v", len(closes), beforeRecover, intents)
	}
}
