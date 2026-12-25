package lifecycle

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/engine/protocol"
	"github.com/kekawia/net-switch/internal/localipc"
)

// 2026-12-24: Control allowed a start 25 s in all, the engine's own host 35 s
// for turning routing on alone. The start that Control gave up on was four
// seconds from working.
func TestControlWaitsForAStartAsLongAsTheEnginesHost(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := NewRemote(ctx, func(string) {})
	rpc := &RPC{writes: make(chan rpcWrite, protocol.Outstanding), pending: map[string]chan rpcReply{}, done: make(chan struct{})}
	waits := func(method string) time.Duration {
		go func() { _ = r.sendOn(ctx, rpc, "instance", 1, method, nil, "", "", nil) }()
		deadline, ok := (<-rpc.writes).ctx.Deadline()
		if !ok {
			t.Fatal(method, "is not bounded")
		}
		return time.Until(deadline)
	}
	if wait := waits("start"); wait <= nativeStartBound || wait > nativeStartBound+10*time.Second {
		t.Fatalf("a start may take %s, the engine's host allows %s", wait, nativeStartBound)
	}
	if wait := waits("apply"); wait > 25*time.Second {
		t.Fatalf("an ordinary request now waits %s", wait)
	}
}

// Turning routing off during a start undoes it cleanly: the engine learns of
// it, is stopped the ordinary way, and nothing counts as a failure. The
// fixture fails the test on a forced stop.
func TestAGivenUpStartIsUndoneCleanly(t *testing.T) {
	f := newNativeFixture(t, nativeProber{})
	entered, undone := make(chan struct{}), make(chan struct{})
	f.runtime.slow = func(ctx context.Context) error {
		f.runtime.state.Store("starting")
		close(entered)
		<-ctx.Done()
		f.runtime.state.Store("off")
		close(undone)
		return ctx.Err()
	}
	rev := testRevision(1)
	f.remote.Restore(&rev)
	ctx, giveUp := context.WithCancel(context.Background())
	started := make(chan error, 1)
	go func() { started <- f.remote.Start(ctx, rev.Policy) }()
	<-entered
	giveUp()
	select {
	case err := <-started:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a given up start still held Control")
	}
	select {
	case <-undone:
	case <-time.After(5 * time.Second):
		t.Fatal("the engine was not told")
	}
	if err := f.remote.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s := f.remote.Snapshot(); s.Status != "off" || s.FailureID != "" || s.Error != nil {
		t.Fatalf("%+v", s)
	}
}

// Before the service is up there is no engine to undo anything, and one that
// is only just starting can't be stopped cleanly. So it still comes up, and is
// not asked to route.
func TestAStartGivenUpEarlyStillAttaches(t *testing.T) {
	f := newNativeFixture(t, nativeProber{})
	ctx, giveUp := context.WithCancel(context.Background())
	dialed := f.remote.dial
	up := false
	f.remote.dial = func(ctx context.Context, e localipc.Endpoint) (*localipc.Conn, error) {
		if !up {
			return nil, errors.New("the service is not running")
		}
		return dialed(ctx, e)
	}
	f.remote.startService = func(service context.Context, _ string) error {
		giveUp()
		up = true
		return service.Err()
	}
	rev := testRevision(1)
	f.remote.Restore(&rev)
	if err := f.remote.Start(ctx, rev.Policy); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if f.runtime.starts.Load() != 0 {
		t.Fatal("the engine was asked to route after all")
	}
	if err := f.remote.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s := f.remote.Snapshot(); s.Status != "off" || s.FailureID != "" {
		t.Fatalf("%+v", s)
	}
}

// Attaching waits for whatever the engine is still doing. On 2026-12-24 the
// window then said "Turning off routing" for five more seconds, though nobody
// had, because the engine had said so before the wait.
func TestAttachingShowsTheOutcomeNotTheWait(t *testing.T) {
	f := newNativeFixture(t, nativeProber{})
	entered, finish := make(chan struct{}), make(chan struct{})
	f.runtime.slow = func(context.Context) error {
		f.runtime.state.Store("stopping")
		close(entered)
		<-finish
		f.runtime.state.Store("error")
		f.runtime.lastError.Store("the start did not work")
		return errors.New("the start did not work")
	}
	server := f.server
	if reply := server.Handle(context.Background(), protocol.Request{ID: "attach", Method: "attach", Instance: server.Instance}); reply.Error != "" {
		t.Fatal(reply.Error)
	}
	native, err := nativeRevision(testRevision(1))
	if err != nil {
		t.Fatal(err)
	}
	go server.Handle(context.Background(), protocol.Request{ID: "start", Method: "start", Instance: server.Instance, Epoch: 1, Revision: &native})
	<-entered
	attached := make(chan error, 1)
	go func() { attached <- f.remote.Attach(context.Background(), false) }()
	select {
	case err := <-attached:
		t.Fatal("attached in the middle of a start", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(finish)
	select {
	case err := <-attached:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("did not attach")
	}
	if s := f.remote.Snapshot(); s.Status != "error" || s.Error == nil || *s.Error != "the start did not work" {
		t.Fatalf("shows %q after attaching", s.Status)
	}
}
