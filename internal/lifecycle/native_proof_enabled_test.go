//go:build lifecycle_test

package lifecycle

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/engine/testfake"
)

type proofDevice struct {
	*testfake.Tun
	bound   context.Context
	batches int
	closing bool
}

func (d *proofDevice) Stats() any                         { return "native counters" }
func (d *proofDevice) BindIOContext(ctx context.Context)  { d.bound = ctx }
func (d *proofDevice) BeginClose()                        { d.closing = true }
func (d *proofDevice) RXChecksumVerified([]byte) bool     { return true }
func (d *proofDevice) WriteBatch(p [][]byte) (int, error) { d.batches++; return len(p), nil }

func TestNativeReadFaultPreservesDeviceDiagnosticsAndFastPaths(t *testing.T) {
	d := &proofDevice{Tun: testfake.NewTun()}
	defer d.Close()
	r := &stalledReader{TunDevice: d, late: new(atomic.Int64)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.BindIOContext(ctx)
	if d.bound != ctx || r.Stats() != "native counters" || !r.RXChecksumVerified(nil) {
		t.Fatal("read fault hid the native device contract")
	}
	n, err := r.WriteBatch([][]byte{[]byte("first"), []byte("second")})
	if err != nil || n != 2 || d.batches != 1 {
		t.Fatal("read fault changed batch output", n, err, d.batches)
	}
	r.BeginClose()
	if !d.closing {
		t.Fatal("read fault hid native teardown")
	}
}

// The late mode must be late, lose nothing, keep the order across being
// switched off, and end with the engine's context.
func TestNativeReadFaultDeliversLateInOrder(t *testing.T) {
	d := testfake.NewTun()
	var late atomic.Int64
	r := &stalledReader{TunDevice: d, late: &late}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.BindIOContext(ctx)
	next := func() byte {
		select {
		case p := <-d.Out:
			return p[0]
		case <-time.After(5 * time.Second):
			t.Fatal("a late packet was lost")
			return 0
		}
	}
	send := func(first byte) {
		if n, err := r.WriteBatch([][]byte{{first}, {first + 1}}); n != 2 || err != nil {
			t.Fatal(n, err)
		}
	}
	send(0)
	if next() != 0 || next() != 1 {
		t.Fatal("order before the fault")
	}
	late.Store(200)
	began := time.Now()
	send(2)
	late.Store(0)
	send(4)
	for want := byte(2); want < 6; want++ {
		if got := next(); got != want {
			t.Fatalf("packet %d arrived in place of %d", got, want)
		}
	}
	if took := time.Since(began); took < 200*time.Millisecond {
		t.Fatal("the late packets came after", took)
	}
	cancel()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
}
