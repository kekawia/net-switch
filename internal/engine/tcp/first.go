package tcp

import (
	"context"
	"time"

	"github.com/kekawia/net-switch/internal/engine/flowapi"
	"github.com/kekawia/net-switch/internal/engine/sniff"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	gtcp "gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// FirstMessageWait bounds how long an app with places matched by site name
// may take to send its first bytes before its line is chosen without a name.
// Apps that wait for the server to speak first (SSH, mail) pay it once per
// connection. sing-box waits the same 300 ms by default.
const FirstMessageWait = 300 * time.Millisecond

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

// readFirst reads the app's first message, up to sniff.MaxFirstMessage bytes
// or FirstMessageWait, and the site name in it. The bytes go to the far end
// once it is connected; an abort or the app closing ends the read early.
func readFirst(a *appSide) ([]byte, string) {
	conn := gonet.NewTCPConn(&a.relay.queue, a.ep)
	_ = conn.SetReadDeadline(time.Now().Add(FirstMessageWait))
	defer conn.SetReadDeadline(time.Time{})
	buf := make([]byte, 0, sniff.MaxFirstMessage)
	for len(buf) < cap(buf) {
		n, err := conn.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if n > 0 {
			if name, status := sniff.Stream(buf); status != sniff.More {
				return buf, name
			}
		}
		if err != nil {
			break
		}
	}
	return buf, ""
}
