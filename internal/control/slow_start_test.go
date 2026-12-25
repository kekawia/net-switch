package control

import (
	"context"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/control/engine"
	js "github.com/kekawia/net-switch/internal/jsvalue"
)

// slowEngine is the engine on a PC at its limit: turning routing on takes
// until it is released or given up, and the client reports "starting" from
// then until the engine has stopped.
type slowEngine struct {
	*fakeEngine
	entered, release, stopping, stop chan struct{}
	starting                         atomic.Bool
}

func (e *slowEngine) Snapshot() engine.Snapshot {
	s := e.fakeEngine.Snapshot()
	if e.starting.Load() {
		s.Status = "starting"
	}
	return s
}

func (e *slowEngine) Start(ctx context.Context, p engine.Policy) error {
	e.starting.Store(true)
	close(e.entered)
	select {
	case <-e.release:
		e.starting.Store(false)
		return e.fakeEngine.Start(ctx, p)
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (e *slowEngine) Stop(ctx context.Context) error {
	close(e.stopping)
	<-e.stop
	e.starting.Store(false)
	return e.fakeEngine.Stop(ctx)
}

func slowCore(t *testing.T) (*Core, *slowEngine) {
	t.Helper()
	c, e, _, _ := testCore(t, map[string]any{"lines": testLines()})
	c.op.ServiceMode = true
	slow := &slowEngine{fakeEngine: e, entered: make(chan struct{}), release: make(chan struct{}), stopping: make(chan struct{}), stop: make(chan struct{})}
	c.op.Engine = slow
	return c, slow
}

func soon[T any](t *testing.T, what string, from <-chan T) T {
	t.Helper()
	select {
	case v := <-from:
		return v
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting: " + what)
		panic("unreachable")
	}
}

func shownRouting(c *Core) map[string]any { return js.Object(c.State()["routing"]) }

// Turn off used to wait behind the start, up to 25 seconds, and a start may
// now take as long as the engine needs. Whoever turned routing off, quit or
// shut the PC down gets the start undone instead, and it is no failure.
func TestTurningOffDoesNotWaitBehindASlowStart(t *testing.T) {
	for name, off := range map[string]func(*Core) error{
		"turned off": func(c *Core) error { return c.Routing(context.Background(), false) },
		"quit":       func(c *Core) error { return c.Shutdown(context.Background()) },
		"shut down":  func(c *Core) error { return c.ShutdownForService(context.Background()) },
	} {
		t.Run(name, func(t *testing.T) {
			c, e := slowCore(t)
			turnedOn, turnedOff := make(chan error, 1), make(chan error, 1)
			go func() { turnedOn <- c.Routing(context.Background(), true) }()
			soon(t, "the start", e.entered)
			if s := shownRouting(c); s["status"] != "starting" || s["wanted"] != true {
				t.Fatal("before turning it off", s)
			}
			go func() { turnedOff <- off(c) }()
			soon(t, "the start to be given up", e.stopping)
			if s := shownRouting(c); s["status"] != "stopping" || s["wanted"] != false {
				t.Fatal("while the start is undone", s)
			}
			if err := soon(t, "whoever turned it on", turnedOn); err != nil {
				t.Fatal("being turned off made the start an error:", err)
			}
			close(e.stop)
			if err := soon(t, "whoever turned it off", turnedOff); err != nil {
				t.Fatal(err)
			}
			if s := e.Snapshot(); s.Status != "off" || !slices.Equal(e.calls, []string{"apply", "stop"}) || len(c.failureTimes) != 0 {
				t.Fatalf("status=%s calls=%v failures=%v", s.Status, e.calls, c.failureTimes)
			}
		})
	}
}

// The window waits for the answer with its button disabled. It gets the state
// while the engine is still starting, so routing can be turned off again. The
// check after an update asks Routing instead, which waits for the outcome.
func TestTheSwitchAnswersWhileASlowStartGoesOn(t *testing.T) {
	defer func(d time.Duration) { startAnswer = d }(startAnswer)
	startAnswer = 20 * time.Millisecond
	c, e := slowCore(t)
	answered, checked := make(chan error, 1), make(chan error, 1)
	go func() {
		_, err := c.Action(context.Background(), "POST", "/api/routing", map[string]any{"on": true})
		answered <- err
	}()
	soon(t, "the start", e.entered)
	if err := soon(t, "the answer", answered); err != nil {
		t.Fatal(err)
	}
	if s := shownRouting(c); s["status"] != "starting" || s["wanted"] != true {
		t.Fatal(s)
	}
	e.entered = make(chan struct{}) // it asks for a start of its own
	go func() { checked <- c.Routing(context.Background(), true) }()
	select {
	case err := <-checked:
		t.Fatal("the check after an update did not wait for the outcome", err)
	case <-time.After(200 * time.Millisecond):
	}
	close(e.release)
	if err := soon(t, "the outcome", checked); err != nil || e.Snapshot().Status != "on" {
		t.Fatal(err, e.Snapshot().Status)
	}
}
