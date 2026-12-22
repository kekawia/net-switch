package control

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/apps"
	"github.com/kekawia/net-switch/internal/control/engine"
)

// lineStory plays a line's life second by second. flows is what the engine
// lists at a second, works whether a check started then gets an answer.
type lineStory struct {
	seconds int
	flows   func(origin time.Time, second int) []engine.Connection
	works   func(second int) bool
}

// play runs a story against line a1 with the timing of real checks: one that
// gets no answer ends at its 10 s limit, one that passes ends within the
// second. It returns the seconds a1 went down and the log.
func (story lineStory) play(t *testing.T) (downAt []int, closed int, logs []string) {
	t.Helper()
	c, e, clock, files := testCore(t, map[string]any{"lines": testLines(), "combine": true, "combineMode": "manual"})
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	origin := clock.Now()
	type check struct {
		started int
		passes  bool
		finish  func()
	}
	var (
		mu      sync.Mutex
		checks  []check
		second  int
		current check
		full    int
	)
	e.probe = func(r engine.ProbeRequest) engine.ProbeResult {
		mu.Lock()
		defer mu.Unlock()
		passes := current.passes
		if r.Line != "a1" {
			passes = true
		} else if !r.Quick {
			// The two operators of the round come first. More is a last look,
			// which finds the line as it is now.
			if full++; full > 2 {
				passes = story.works(second)
			}
		}
		if passes {
			return engine.ProbeResult{Outcome: engine.OK, Delay: ptr(float64(30))}
		}
		return engine.ProbeResult{Outcome: engine.LineFailed, Error: "i/o timeout"}
	}
	c.op.ProbeBackground = func(line string, run func()) {
		if line == "a1" {
			checks = append(checks, check{second, story.works(second), run})
			return
		}
		run()
	}
	up := true
	for second = 1; second <= story.seconds; second++ {
		clock.advance(1000)
		checks = slices.DeleteFunc(checks, func(done check) bool {
			if !done.passes && second-done.started < 10 {
				return false
			}
			mu.Lock()
			current, full = done, 0
			mu.Unlock()
			done.finish()
			return true
		})
		c.mu.Lock()
		c.routesAt = c.now()
		c.mu.Unlock()
		e.mu.Lock()
		e.connections = story.flows(origin, second)
		e.mu.Unlock()
		if err := c.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		if now := *c.lanes["a1"].health.Up; now != up {
			if up = now; !up {
				downAt = append(downAt, second)
			}
		}
	}
	for _, call := range e.calls {
		if strings.HasPrefix(call, "close:") {
			closed++
		}
	}
	return downAt, closed, files.logs
}

func storyFlow(id string, start time.Time, to string, down float64) engine.Connection {
	v := engine.Connection{Connection: apps.Connection{ID: id, Start: start.Format(time.RFC3339Nano), Download: down, Chains: []string{"line-a1"}}, TCP: true}
	if to != "" {
		v.Upload = 2000
		v.Destination = netip.MustParseAddrPort(to)
		v.Host = v.Destination.Addr().String()
	}
	return v
}

// quietFlows are 16 open connections with nothing to say, and from second 21
// on an app that waits for a server until the line answers again.
func quietFlows(origin time.Time, second, answersAgain int) []engine.Connection {
	flows := []engine.Connection{}
	for i := range 16 {
		flows = append(flows, storyFlow(fmt.Sprintf("open-%d", i), origin.Add(-10*time.Minute), fmt.Sprintf("203.0.113.%d:443", i+1), 2000))
	}
	if second >= 21 && second < answersAgain {
		flows = append(flows, storyFlow("waiting", origin.Add(21*time.Second), "", 0))
	}
	return flows
}

// On 2026-12-21 the cable stopped answering for some ten seconds, five times.
// Each time it worked again when the last of three checks ran out of time, and
// was called down all the same: every connection on it was closed.
func TestLineThatAnswersAgainIsNotCalledDown(t *testing.T) {
	const back = 34
	down, closed, logs := lineStory{seconds: 90, works: func(s int) bool { return s < 20 || s >= back },
		flows: func(origin time.Time, s int) []engine.Connection { return quietFlows(origin, s, back) }}.play(t)
	if len(down) != 0 || closed != 0 {
		t.Fatalf("the line went down at %v and %d connections were closed, though it answered again at second %d", down, closed, back)
	}
	if !slices.ContainsFunc(logs, func(l string) bool { return strings.HasPrefix(l, "Ethernet was slow to answer but answers now") }) {
		t.Fatalf("the log does not tell that a last look kept the line up: %q", logs)
	}
}

// One app receiving an answer, however slowly, shows that the line works while
// new connections can't get through.
func TestLineStillBringingDataIsNotCalledDown(t *testing.T) {
	down, closed, _ := lineStory{seconds: 90, works: func(s int) bool { return s < 20 || s >= 60 },
		flows: func(origin time.Time, s int) []engine.Connection {
			return append(quietFlows(origin, s, 60), storyFlow("answer", origin.Add(-time.Minute), "203.0.113.99:443", 4000+2000*float64(s)))
		}}.play(t)
	if len(down) != 0 || closed != 0 {
		t.Fatalf("the line went down at %v and %d connections were closed while an app was receiving", down, closed)
	}
}

// A real outage is still found and its connections closed, also when something
// before the internet keeps answering or a connection says a last word.
func TestSilentLineIsStillCalledDown(t *testing.T) {
	for name, extra := range map[string]func(origin time.Time, s int) []engine.Connection{
		"silence": func(time.Time, int) []engine.Connection { return nil },
		"the provider's DNS server answers": func(origin time.Time, s int) []engine.Connection {
			return []engine.Connection{storyFlow("dns", origin.Add(-time.Minute), "198.51.100.53:53", 100*float64(s))}
		},
		"the modem's own page answers": func(origin time.Time, s int) []engine.Connection {
			return []engine.Connection{storyFlow("modem", origin.Add(-time.Minute), "192.168.100.1:80", 100*float64(s))}
		},
		"one keep-alive gets through": func(origin time.Time, s int) []engine.Connection {
			said := 100.0
			if s >= 28 {
				said = 200
			}
			return []engine.Connection{storyFlow("keep-alive", origin.Add(-time.Minute), "203.0.113.99:443", said)}
		},
	} {
		t.Run(name, func(t *testing.T) {
			down, closed, logs := lineStory{seconds: 60, works: func(s int) bool { return s < 20 },
				flows: func(origin time.Time, s int) []engine.Connection {
					return append(quietFlows(origin, s, 1000), extra(origin, s)...)
				}}.play(t)
			if len(down) != 1 || down[0] > 37 {
				t.Fatalf("an outage from second 20 on was found at %v, want one by second 37", down)
			}
			if closed < 16 {
				t.Fatalf("only %d connections on the dead line were closed", closed)
			}
			if !slices.ContainsFunc(logs, func(l string) bool {
				return strings.HasPrefix(l, "Ethernet fails its tests: in the last 15 s it received about ") &&
					strings.Contains(l, "an app had waited") && strings.HasSuffix(l, "i/o timeout; i/o timeout; i/o timeout; i/o timeout")
			}) {
				t.Fatalf("the log does not say what the checks saw: %q", logs)
			}
		})
	}
}

// On 2026-12-22 a cable that was out for 35 seconds was never called down.
// The system takes what an app uploads into each connection's buffer at once,
// also on a dead line, and every such burst counted as traffic.
func TestUploadsHandedToADeadLineDoNotKeepItUp(t *testing.T) {
	down, closed, _ := lineStory{seconds: 80, works: func(s int) bool { return s < 20 },
		flows: func(origin time.Time, s int) []engine.Connection {
			flows := quietFlows(origin, s, 1000)
			// One more connection takes a burst every three seconds.
			for i := range 12 {
				flows[i].Upload = 2000
				if s >= 20+3*i {
					flows[i].Upload += 128 << 10
				}
			}
			return flows
		}}.play(t)
	if len(down) != 1 || down[0] > 42 {
		t.Fatalf("an outage from second 20 on was found at %v, want one by second 42", down)
	}
	if closed < 16 {
		t.Fatalf("only %d connections on the dead line were closed", closed)
	}
}

// An upload the other side keeps taking fills a slow line, so new connections
// can't get through for a while. The line works.
func TestLongUploadDoesNotCallTheLineDown(t *testing.T) {
	down, closed, _ := lineStory{seconds: 100, works: func(s int) bool { return s < 20 || s > 62 },
		flows: func(origin time.Time, s int) []engine.Connection {
			flows := quietFlows(origin, s, 63)
			flows[0].Upload = 2000 + 100_000*float64(min(max(s-16, 0), 44))
			return flows
		}}.play(t)
	if len(down) != 0 || closed != 0 {
		t.Fatalf("the line went down at %v and %d connections were closed during an upload", down, closed)
	}
}

// While both lines are out, apps are sent back to the dead one and open
// connections there. Those close too when the other line works again.
func TestConnectionsOpenedWhileBothLinesWereOutAreClosed(t *testing.T) {
	c, e, clock, _ := testCore(t, map[string]any{"lines": testLines(), "combine": true, "combineMode": "manual"})
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	origin, second := clock.Now(), 0
	e.probe = func(r engine.ProbeRequest) engine.ProbeResult {
		if (r.Line == "a1" && second >= 20) || (r.Line == "b2" && second >= 60 && second < 100) {
			return engine.ProbeResult{Outcome: engine.LineFailed}
		}
		return engine.ProbeResult{Outcome: engine.OK, Delay: ptr(float64(30))}
	}
	closed := map[string]int{}
	e.beforeClose = func(r engine.CloseRequest) error {
		for _, id := range r.ConnectionIDs {
			closed[id]++
		}
		return nil
	}
	opened := map[string]int{"before": 0, "during": 85}
	for second = 1; second <= 200; second++ {
		clock.advance(1000)
		c.mu.Lock()
		c.routesAt = c.now()
		c.mu.Unlock()
		flows := []engine.Connection{}
		for id, from := range opened {
			if second >= from && closed[id] == 0 {
				flows = append(flows, storyFlow(id, origin.Add(time.Duration(from)*time.Second), "203.0.113.7:443", 100))
			}
		}
		e.mu.Lock()
		e.connections = flows
		e.mu.Unlock()
		if err := c.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		if second == 99 && (closed["before"] != 1 || closed["during"] != 0) {
			t.Fatalf("with both lines out: closed %v, want only the connection from before the outage", closed)
		}
	}
	if closed["before"] != 1 || closed["during"] != 1 {
		t.Fatalf("closed %v, want each connection on the dead line once", closed)
	}
}
