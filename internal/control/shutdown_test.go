package control

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// At a Windows shutdown the engine's service is stopped at the same moment
// (Windows ignores dependencies then), so Control's own stop request can find
// it gone. Every shutdown on the owner's PC from 2026-11-23 to 12-04 ended
// Control with "quit failed: A system shutdown is in progress." or "engine
// stop was not acknowledged: EOF", and Windows logged the service as failed,
// although the engine had cleaned up on its own stop each time.
func TestSystemShutdownQuitsCleanlyWhenTheEngineIsAlreadyGone(t *testing.T) {
	for _, gone := range []error{
		errors.New("A system shutdown is in progress."),
		errors.New("engine stop was not acknowledged: EOF"),
	} {
		t.Run(gone.Error(), func(t *testing.T) {
			c, engine, _, files := testCore(t, map[string]any{"lines": testLines()})
			c.op.ServiceMode = true
			if err := c.Routing(context.Background(), true); err != nil {
				t.Fatal(err)
			}
			engine.failure = gone
			if err := c.ShutdownForSystem(context.Background()); err != nil {
				t.Fatalf("Control failed a Windows shutdown that found the engine gone: %v", err)
			}
			if c.op.Journal.Values()["wanted"] != false {
				t.Fatal("a Windows shutdown did not record the same stop as a service stop")
			}
			c.mu.Lock()
			quitting := c.quitting
			c.mu.Unlock()
			if !quitting {
				t.Fatal("Control stopped quitting, so a new start could still begin")
			}
			if !slices.Contains(files.logs, "quit") || !slices.ContainsFunc(files.logs, func(line string) bool {
				return strings.Contains(line, "stops the engine's service itself") && strings.Contains(line, gone.Error())
			}) {
				t.Fatalf("the log does not say why the stop request ended: %q", files.logs)
			}
		})
	}
}

// Outside a Windows shutdown nothing else stops the engine, so a stop that
// could not reach it is still Control's failure, as before.
func TestServiceStopStillFailsWhenTheEngineDoesNotStop(t *testing.T) {
	c, engine, _, files := testCore(t, map[string]any{"lines": testLines()})
	c.op.ServiceMode = true
	if err := c.Routing(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	engine.failure = errors.New("engine stop was not acknowledged: EOF")
	if err := c.ShutdownForService(context.Background()); err == nil {
		t.Fatal("a service stop that could not stop the engine reported success")
	}
	c.mu.Lock()
	quitting := c.quitting
	c.mu.Unlock()
	if quitting || slices.Contains(files.logs, "quit") {
		t.Fatal("a failed service stop still quit")
	}
}
