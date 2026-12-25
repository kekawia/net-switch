package lifecycle

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	ce "github.com/kekawia/net-switch/internal/control/engine"
	"github.com/kekawia/net-switch/internal/engine/host"
	"github.com/kekawia/net-switch/internal/engine/platform"
	"github.com/kekawia/net-switch/internal/localipc"
	"github.com/kekawia/net-switch/internal/service"
)

// endedRemote is attached to an engine that has just ended by itself. Its
// leftovers are cleaned up until cleaned is set.
func endedRemote(t *testing.T, before ce.Snapshot) (r *Remote, cleaned *atomic.Bool) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	cleaned = &atomic.Bool{}
	r = NewRemote(ctx, func(string) {})
	r.dial = func(context.Context, localipc.Endpoint) (*localipc.Conn, error) {
		return nil, errors.New("the engine's service is not running")
	}
	r.queryService = func(string) (service.Status, error) {
		s := service.Status{Stopped: true, ExitKnown: true, ExitCode: 1, Cleanup: "running"}
		if cleaned.Load() {
			s.Cleanup = "complete"
		}
		return s, nil
	}
	r.outcome = func(instance string) (host.Outcome, error) {
		return host.Outcome{Instance: instance, State: "complete", Reason: "failure"}, nil
	}
	r.instance, r.snapshot = "0123456789abcdef0123456789abcdef", before
	r.disconnect(nil, errors.New("engine connection closed"))
	return r, cleaned
}

func recovered(t *testing.T, r *Remote) ce.Snapshot {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		r.mu.Lock()
		recovering := r.recovering
		r.mu.Unlock()
		if !recovering {
			return r.Snapshot()
		}
	}
	t.Fatal("recovery did not finish")
	return ce.Snapshot{}
}

// Turned off while the leftovers of an engine that ended by itself are still
// being cleaned up: routing is off, and stays shown as off.
func TestTurnedOffRightAfterTheEngineEnded(t *testing.T) {
	r, cleaned := endedRemote(t, ce.Snapshot{Status: "on"})
	if err := r.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	cleaned.Store(true)
	if s := recovered(t, r); s.Status != "off" || s.Error != nil {
		t.Fatalf("status %s, error %v", s.Status, *s.Error)
	}
}

// Only the engine watches a kill switch that it stepped aside for. Once it has
// ended nobody does, so nothing may go on waiting for that VPN.
func TestAnEndedEngineWaitsForNoVPN(t *testing.T) {
	r, cleaned := endedRemote(t, ce.Snapshot{Status: "error", VPNFirewall: &platform.VPNFirewall{Blocked: true, SteppedOut: true, Blocker: "WireGuard"}})
	cleaned.Store(true)
	if s := recovered(t, r); s.Status != "error" || s.FailureID == "" || s.VPNFirewall != nil {
		t.Fatalf("status %s, failure %q, still waiting for %+v", s.Status, s.FailureID, s.VPNFirewall)
	}
}
