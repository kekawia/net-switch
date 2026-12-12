package tcp

import (
	"context"
	"time"

	"github.com/kekawia/net-switch/internal/engine/flowapi"
	"github.com/kekawia/net-switch/internal/engine/sniff"
	"gvisor.dev/gvisor/pkg/tcpip"
	gtcp "gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// appSide is the app's end of a connection once its handshake is accepted:
// the endpoint and the hooks that close or abort it while setup owns it.
type appSide struct {
	relay         *readyRelay
	closed        waiter.Entry
	ep            tcpip.Endpoint
	abort         func()
	closeEndpoint func()
	stopApp       func() bool
}

// acceptApp completes the app's handshake. On failure it has already
// discarded the handshake and released the endpoint, and returns nil.
func (f *Forwarder) acceptApp(ctx context.Context, r *gtcp.ForwarderRequest, ticket flowapi.Ticket, pending *pendingOpen, discardHandshake func()) *appSide {
	a := &appSide{relay: new(readyRelay)}
	wq := &a.relay.queue
	// A closing queue can hand off a SYN before its drain returns. A tuple
	// lookup can then find a newer pending request. Only this request's own
	// endpoint notification authorizes retiring it from the ingress fence.
	a.closed = waiter.NewFunctionEntry(waiter.EventHUp, func(waiter.EventMask) { pending.hungUp.Store(true) })
	wq.EventRegister(&a.closed)
	ep, errTCP := r.CreateEndpoint(wq)
	if errTCP != nil {
		// TCP already handled the failed handshake. In particular an app RST
		// must not receive another reset from admission during deferred cleanup.
		// Retire before removing pending: the ingress fence may arrive after
		// Complete, while remote.Close still holds up this goroutine's defers.
		discardHandshake()
		wq.EventUnregister(&a.closed)
		return nil
	}
	a.ep = ep
	a.abort = func() {
		if closeAdmissionEnabled {
			ticket.Retire()
		}
		ep.Abort()
	}
	// Setup owns Close until the relay takes over. Only the blocking fallback
	// needs a retained OnceFunc; readiness has one serialized close owner.
	a.closeEndpoint = ep.Close
	a.stopApp = context.AfterFunc(ctx, a.abort)
	if ctx.Err() != nil {
		// The handshake succeeded; Abort owns the reset, not admission.
		discardHandshake()
		a.abort()
		setupOwns := false
		a.release(&setupOwns)
		return nil
	}
	return a
}

// release undoes acceptApp unless the relay has taken the endpoint over.
func (a *appSide) release(handedOff *bool) {
	if !*handedOff {
		a.stopApp()
		a.closeEndpoint()
	}
	a.relay.queue.EventUnregister(&a.closed)
}

// readFirst peeks at the app's first message, up to sniff.MaxFirstMessage
// bytes or sniff.FirstMessageWait, and returns the site name in it. The bytes
// stay queued in the app's endpoint and reach the far end through the relay
// like every later byte: Windows' relay sockets refuse a plain write. An
// abort, or the app closing or resetting, ends the wait early.
func readFirst(a *appSide) string {
	arrived := make(chan struct{}, 1)
	entry := waiter.NewFunctionEntry(waiter.ReadableEvents|waiter.EventHUp|waiter.EventErr, func(waiter.EventMask) {
		select {
		case arrived <- struct{}{}:
		default:
		}
	})
	// Registered before the first peek, so bytes arriving between a peek and
	// the wait still wake it.
	a.relay.queue.EventRegister(&entry)
	defer a.relay.queue.EventUnregister(&entry)
	timer := time.NewTimer(sniff.FirstMessageWait)
	defer timer.Stop()
	buf := make([]byte, sniff.MaxFirstMessage)
	for {
		w := tcpip.SliceWriter(buf)
		result, err := a.ep.Read(&w, tcpip.ReadOptions{Peek: true})
		n := result.Count
		if n > 0 {
			if name, status := sniff.Stream(buf[:n]); status != sniff.More {
				return name
			}
		}
		// A full peek, the app's FIN or reset, or an abort: no more is coming.
		if _, empty := err.(*tcpip.ErrWouldBlock); n == len(buf) || (err != nil && !empty) || gtcp.EndpointState(a.ep.State()) != gtcp.StateEstablished {
			return ""
		}
		select {
		case <-arrived:
		case <-timer.C:
			return ""
		}
	}
}
