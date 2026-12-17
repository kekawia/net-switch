package tcp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kekawia/net-switch/internal/engine/flowapi"
	"github.com/kekawia/net-switch/internal/engine/limit"
	"github.com/kekawia/net-switch/internal/engine/platform"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/waiter"
)

// Each relay is queued at most once, including while a worker owns it. Waiter
// callbacks run under gVisor locks: they only enqueue, never perform I/O, wait
// for a worker, unregister themselves, or acquire an endpoint lock.
type relayWorkers struct {
	mu         sync.Mutex
	head, tail *readyRelay
	wake       chan struct{}
	stop       chan struct{}
	stopOnce   sync.Once
	wg         sync.WaitGroup
	finished   *sync.Cond
	bufferMu   sync.Mutex
	loans      int
	bufferPeak int
	waiting    []*readyRelay
	appLoans   map[string]int
}

// Loans cover only a synchronous peek/write/discard operation. A stalled
// destination leaves its bytes in the source socket and returns the loan.
// FIFO reservations prevent a previous holder overtaking a waiting relay.
const RelayHeldBudget = 16 << 20
const RelayAppLoans = 32
const maxBulkLoans = 4

type relayDirection struct {
	blocked, finished bool
	paused            bool // waits for its turn under the app's limit
	turn              limit.Turn
}

// Endpoint I/O consumes these adapters synchronously. Reuse them per worker
// rather than allocating an interface-backed reader/writer for every chunk.
type relayScratch struct {
	receive tcpip.SliceWriter
	discard discardWriter
	send    bytes.Reader
	buffer  [RelayBuffer]byte
	bulk    []byte
}

// discardWriter consumes up to n bytes from the app's endpoint without
// copying them: the relay has already peeked and sent them. gVisor's
// endpoint Read trims exactly what a writer accepted, so a short write leaves
// the rest queued, as SliceWriter's would.
type discardWriter struct{ n int }

func (d *discardWriter) Write(b []byte) (int, error) {
	if len(b) <= d.n {
		d.n -= len(b)
		return len(b), nil
	}
	n := d.n
	d.n = 0
	return n, io.ErrShortWrite
}

type readyRelay struct {
	workers                        *relayWorkers
	next                           *readyRelay
	initializing, scheduled, again bool // workers.mu
	closed                         atomic.Bool
	cancelled                      atomic.Bool
	ctx                            context.Context
	c                              *connection
	connection                     connection
	queue                          waiter.Queue
	forward                        *Forwarder
	remote                         platform.ReadyTCP
	watch                          platform.Readiness
	wq                             *waiter.Queue
	entry                          waiter.Entry
	up, down                       relayDirection
	window                         int       // the receive buffer it was given, 0 for the system's own; worker only, like the next three
	grown                          int       // what it needs without a limit
	looked                         time.Time // at what it needs
	seen                           uint64    // c.down then
	waitBuffer                     bool      // worker only
	app                            string
	queued, granted                bool // workers.bufferMu
}

func newRelayWorkers() *relayWorkers {
	// Leave scheduling capacity for ordered ingress, the TUN writer and
	// ACK processing while keeping worker scratch and concurrent send queues bounded.
	n := min(8, max(2, (runtime.GOMAXPROCS(0)+1)/2))
	w := &relayWorkers{wake: make(chan struct{}, n), stop: make(chan struct{}), appLoans: make(map[string]int)}
	w.finished = sync.NewCond(&w.mu)
	for range n {
		w.wg.Go(w.run)
	}
	return w
}

// Additional loans are opportunistic. A reserved FIFO grant is exactly one
// loan, and a newcomer cannot claim even a single slot ahead of a waiter.
func (w *relayWorkers) borrow(r *readyRelay, want int) int {
	w.bufferMu.Lock()
	defer w.bufferMu.Unlock()
	if r.granted {
		r.granted = false
		return 1
	}
	if r.queued || len(w.waiting) != 0 || w.loans == RelayHeldBudget/RelayBuffer || w.appLoans[r.app] == RelayAppLoans {
		if !r.queued {
			r.queued = true
			w.waiting = append(w.waiting, r)
		}
		r.waitBuffer = true
		w.grantLocked()
		return 0
	}
	n := min(want, RelayHeldBudget/RelayBuffer-w.loans, RelayAppLoans-w.appLoans[r.app])
	w.reserveLocked(r, n)
	return n
}

func (w *relayWorkers) reserveLocked(r *readyRelay, n int) {
	if w.appLoans == nil {
		w.appLoans = make(map[string]int)
	}
	w.appLoans[r.app] += n
	w.loans += n
	w.bufferPeak = max(w.bufferPeak, w.loans)
}

func (w *relayWorkers) giveBack(r *readyRelay, n int) {
	w.bufferMu.Lock()
	w.returnLocked(r, n)
	w.grantLocked()
	w.bufferMu.Unlock()
}

func (w *relayWorkers) returnLocked(r *readyRelay, n int) {
	w.loans -= n
	w.appLoans[r.app] -= n
	if w.appLoans[r.app] == 0 {
		delete(w.appLoans, r.app)
	}
}

func (w *relayWorkers) grantLocked() {
	kept := w.waiting[:0]
	for _, r := range w.waiting {
		if r.closed.Load() {
			r.queued = false
			continue
		}
		if w.loans < RelayHeldBudget/RelayBuffer && w.appLoans[r.app] < RelayAppLoans {
			w.reserveLocked(r, 1)
			r.queued, r.granted = false, true
			r.notify()
		} else {
			kept = append(kept, r)
		}
	}
	clear(w.waiting[len(kept):])
	w.waiting = kept
}

func (f *Forwarder) RelayBufferBytes() (int, int) {
	w := f.relays
	w.bufferMu.Lock()
	defer w.bufferMu.Unlock()
	return w.loans * RelayBuffer, w.bufferPeak * RelayBuffer
}

func (r *readyRelay) notify() {
	w := r.workers
	w.mu.Lock()
	if r.closed.Load() {
		w.mu.Unlock()
		return
	}
	if r.initializing || r.scheduled {
		r.again = true
		w.mu.Unlock()
		return
	}
	r.scheduled = true
	w.appendLocked(r)
	w.mu.Unlock()
}

func (w *relayWorkers) appendLocked(r *readyRelay) {
	if w.tail == nil {
		w.head = r
	} else {
		w.tail.next = r
	}
	w.tail = r
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

func (w *relayWorkers) run() {
	scratch := new(relayScratch)
	for {
		select {
		case <-w.stop:
			return
		case <-w.wake:
		}
		for {
			w.mu.Lock()
			r := w.head
			if r != nil {
				w.head = r.next
				if w.head == nil {
					w.tail = nil
				}
				r.next, r.again = nil, false
			}
			w.mu.Unlock()
			if r == nil {
				break
			}
			r.step(scratch)
			w.mu.Lock()
			if r.again && !r.closed.Load() {
				w.appendLocked(r)
			} else {
				r.scheduled = false
			}
			more := w.head != nil
			w.mu.Unlock()
			// A continuously readable connection must not keep every P until
			// Go's preemption interval (longer than the owner lookup budget).
			// Yield between bounded I/O quanta when more relay work is queued.
			if more {
				runtime.Gosched()
			}
		}
	}
}

func (w *relayWorkers) close() {
	w.stopOnce.Do(func() { close(w.stop) })
	w.wg.Wait()
}

func (f *Forwarder) startReadyRelay(ctx context.Context, r *readyRelay, remote platform.ReadyTCP, app string) error {
	c, wq := r.c, &r.queue
	r.workers, r.initializing, r.ctx, r.remote, r.wq, r.app, r.forward = f.relays, true, f.ctx, remote, wq, app, f
	r.cancelled.Store(ctx.Err() != nil)
	wake := r.notify
	r.up.turn.Call, r.down.turn.Call = wake, wake
	watch, err := remote.Watch(wake)
	if err != nil {
		return err
	}
	r.watch = watch
	r.entry.Init(r, waiter.ReadableEvents|waiter.WritableEvents|waiter.EventErr|waiter.EventHUp)
	wq.EventRegister(&r.entry)
	f.wg.Add(1)
	// Once setup is finished, closure is an atomic flag and a work item.
	// Keep no per-flow cancellation context or AfterFunc: cancelling 65,536
	// children must not create 65,536 temporary cleanup goroutines either.
	c.ticket.SetCancel(r.cancel)
	c.ready.Store(r)
	f.relays.mu.Lock()
	r.initializing = false
	f.relays.mu.Unlock()
	r.notify()
	return nil
}

func (r *readyRelay) cancel()                      { r.cancelled.Store(true); r.notify() }
func (r *readyRelay) NotifyEvent(waiter.EventMask) { r.notify() }

func (f *Forwarder) completeConnection(c *connection) {
	f.relays.mu.Lock()
	c.completed.Store(true)
	f.relays.finished.Broadcast()
	f.relays.mu.Unlock()
}

func (r *readyRelay) close(abort bool) {
	if r.closed.Swap(true) {
		return
	}
	r.watch.Detach()
	r.wq.EventUnregister(&r.entry)
	r.up.turn.Leave()
	r.down.turn.Leave()
	r.workers.bufferMu.Lock()
	if r.granted {
		r.granted = false
		r.workers.returnLocked(r, 1)
	}
	r.workers.grantLocked()
	r.workers.bufferMu.Unlock()
	if abort {
		r.remote.SetLinger(0)
		if closeAdmissionEnabled {
			r.c.ticket.Retire()
		}
		r.c.ep.Abort()
	}
	r.remote.Close()
	r.c.ep.Close()
	r.c.releaseAdmission()
	r.forward.completeConnection(r.c)
	r.forward.wg.Done()
}

func stackError(err tcpip.Error) error {
	switch err.(type) {
	case nil:
		return nil
	case *tcpip.ErrWouldBlock:
		return platform.ErrWouldBlock
	case *tcpip.ErrClosedForReceive:
		return io.EOF
	default:
		return errors.New(err.String())
	}
}

func (r *readyRelay) read(up bool, b []byte, scratch *relayScratch) (int, error) {
	if !up {
		return r.remote.TryPeek(b)
	}
	scratch.receive = tcpip.SliceWriter(b)
	result, err := r.c.ep.Read(&scratch.receive, tcpip.ReadOptions{Peek: true})
	scratch.receive = nil
	return result.Count, stackError(err)
}

func (r *readyRelay) discard(up bool, b []byte, scratch *relayScratch) error {
	for len(b) > 0 {
		var n int
		var err error
		if up {
			scratch.discard = discardWriter{n: len(b)}
			result, e := r.c.ep.Read(&scratch.discard, tcpip.ReadOptions{})
			n, err = result.Count, stackError(e)
		} else {
			n, err = r.remote.TryDiscard(b)
		}
		if n < 0 || n > len(b) {
			return io.ErrShortBuffer
		}
		b = b[n:]
		if len(b) == 0 {
			return nil
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrNoProgress
		}
	}
	return nil
}

func (r *readyRelay) write(up bool, b []byte, scratch *relayScratch) (int, error) {
	if up {
		return r.remote.TryWrite(b)
	}
	scratch.send.Reset(b)
	n, err := r.c.ep.Write(&scratch.send, tcpip.WriteOptions{})
	scratch.send.Reset(nil)
	return int(n), stackError(err)
}

type bufferUsageEndpoint interface {
	BufferUsage() (int, int)
}

type burstOutput interface {
	BeginWriteBurst()
	EndWriteBurst()
}

func (r *readyRelay) finishReadEOF(d *relayDirection, up bool) error {
	d.finished = true
	if up {
		if err := r.remote.CloseWrite(); err != nil {
			return err
		}
		// Receive shutdown is cleanup, as in Splice. A peer's FIN can
		// already have moved the endpoint into TIME_WAIT, where another
		// ShutdownRead reports not-connected. It must not abort the
		// lost-final-ACK protection we just established.
		r.c.ep.Shutdown(tcpip.ShutdownRead)
		return nil
	}
	if err := stackError(r.c.ep.Shutdown(tcpip.ShutdownWrite)); err != nil {
		return err
	}
	r.c.releaseAdmission()
	r.remote.CloseRead()
	return nil
}

// directDown moves bytes from the OS socket straight into gVisor's send queue
// without a second MSG_PEEK copy. resizeMu prevents idle shrink between the
// space check and ep.Write, so every byte consumed fits unless the endpoint
// has closed or reset (which aborts both sides).
func (r *readyRelay) directDown(d *relayDirection, b []byte, loans int, usage bufferUsageEndpoint, scratch *relayScratch) (moved int, cont, fallback bool, err error) {
	r.c.resizeMu.Lock()
	_, txUsed := usage.BufferUsage()
	avail := int(r.c.ep.SocketOptions().GetSendBufferSize()) - txUsed
	if avail <= 0 {
		r.c.resizeMu.Unlock()
		if r.c.ep.Readiness(waiter.EventErr|waiter.EventHUp)&(waiter.EventErr|waiter.EventHUp) == 0 {
			r.workers.giveBack(r, loans)
			d.blocked = true
			return 0, false, false, nil
		}
		return 0, false, true, nil
	}
	readBuf := b[:min(len(b), avail)]
	got, readErr := r.remote.TryRead(readBuf)
	if got < 0 || got > len(readBuf) {
		r.c.resizeMu.Unlock()
		r.workers.giveBack(r, loans)
		return 0, false, false, io.ErrShortBuffer
	}
	if got > 0 {
		n, writeErr := r.write(false, readBuf[:got], scratch)
		r.c.resizeMu.Unlock()
		r.workers.giveBack(r, loans)
		if n > 0 {
			r.c.countTransfer(false, uint64(n))
		}
		if writeErr != nil {
			return n, false, false, writeErr
		}
		if n != got {
			return n, false, false, io.ErrShortWrite
		}
		return n, true, false, nil
	}
	r.c.resizeMu.Unlock()
	r.workers.giveBack(r, loans)
	if errors.Is(readErr, platform.ErrWouldBlock) {
		return 0, false, false, nil
	}
	if errors.Is(readErr, io.EOF) {
		return 0, false, false, r.finishReadEOF(d, false)
	}
	if readErr != nil {
		return 0, false, false, readErr
	}
	return 0, false, false, io.ErrNoProgress
}

// direction moves one way's next share of bytes and reports whether there may
// be more: up to what the app's limit lets through now, or limit.Most.
func (r *readyRelay) direction(d *relayDirection, up bool, scratch *relayScratch) (bool, error) {
	d.blocked, d.paused = false, false
	if d.finished {
		return false, nil
	}
	way := flowapi.LimitOf(r.c.ticket).Way(up)
	if !up {
		r.fit(way.Window())
	}
	budget := way.Ask(&d.turn)
	if budget == 0 {
		d.paused = true
		return false, nil
	}
	moved, more, err := r.move(d, up, budget, scratch)
	way.Pay(&d.turn, moved)
	return more, err
}

// fit keeps the receive buffer within most, what the app's limit leaves this
// connection, so a download under way follows the limit too; 0 is no limit.
//
// The system sizes the buffer until it outgrows a limit, and never again after
// that. From then on it holds what the connection moves in a second, which
// grows as long as the buffer is what holds it back. A bigger one would keep
// the line busy after the next limit: the sender may still send everything
// that was once offered to it.
func (r *readyRelay) fit(most int) {
	if most == 0 && r.window == 0 {
		return
	}
	remote, ok := r.remote.(platform.TCPReceiveSizer)
	if !ok {
		return
	}
	if now := time.Now(); now.Sub(r.looked) >= time.Second {
		down := r.c.down.Load()
		if r.window != 0 {
			moved := float64(down-r.seen) / now.Sub(r.looked).Seconds()
			r.grown = max(r.grown, min(16<<20, int(moved)))
		} else if size, err := remote.ReceiveBuffer(); err == nil {
			r.grown = size
		}
		r.looked, r.seen = now, down
	}
	want := r.grown
	if most != 0 {
		want = min(want, most)
	}
	if r.window == 0 && want == r.grown || want > r.window*3/4 && want < r.window*3/2 {
		return // still the system's, or the share changed a little, as it does all the time
	}
	if remote.SetReceiveBuffer(want) == nil {
		r.window = want
	}
}

func (r *readyRelay) move(d *relayDirection, up bool, budget int, scratch *relayScratch) (moved int, more bool, err error) {
	var usage bufferUsageEndpoint
	if !up {
		usage, _ = r.c.ep.(bufferUsageEndpoint)
		if burst, ok := r.forward.out.(burstOutput); ok {
			burst.BeginWriteBurst()
			defer burst.EndWriteBurst()
		}
	}
	// A busy flow yields after a bounded amount of work, so it cannot starve
	// other readiness events, the ordered TUN reader, or process lookups.
	for operations := 0; moved < budget && operations < 32; operations++ {
		want := 1
		if runtime.GOOS == "windows" && !up && r.c.down.Load() >= 512<<10 {
			want = min(maxBulkLoans, (budget-moved+RelayBuffer-1)/RelayBuffer)
		}
		loans := r.workers.borrow(r, want)
		if loans == 0 {
			return moved, false, nil
		}
		b := scratch.buffer[:]
		if loans > 1 {
			if scratch.bulk == nil {
				scratch.bulk = make([]byte, maxBulkLoans*RelayBuffer)
			}
			b = scratch.bulk[:loans*RelayBuffer]
		}
		b = b[:min(len(b), budget-moved)]
		if usage != nil {
			n, cont, fallback, err := r.directDown(d, b, loans, usage, scratch)
			moved += n
			if !fallback {
				if err != nil {
					return moved, false, err
				}
				if cont {
					continue
				}
				return moved, false, nil
			}
		}
		peeked, readErr := r.read(up, b, scratch)
		if peeked < 0 || peeked > len(b) {
			r.workers.giveBack(r, loans)
			return moved, false, io.ErrShortBuffer
		}
		if peeked > 0 {
			n, err := r.write(up, b[:peeked], scratch)
			if n < 0 || n > peeked {
				r.workers.giveBack(r, loans)
				return moved, false, io.ErrShortWrite
			}
			if consumeErr := r.discard(up, b[:n], scratch); consumeErr != nil {
				r.workers.giveBack(r, loans)
				return moved, false, consumeErr
			}
			r.workers.giveBack(r, loans)
			if n > 0 {
				moved += n
				r.c.countTransfer(up, uint64(n))
			}
			if errors.Is(err, platform.ErrWouldBlock) {
				d.blocked = true
				return moved, false, nil
			}
			if err != nil {
				return moved, false, err
			}
			if n == 0 {
				return moved, false, io.ErrNoProgress
			}
			// Re-peek even after a short successful write. EOF is propagated
			// only once every byte before it has actually been consumed.
			continue
		}
		r.workers.giveBack(r, loans)
		if errors.Is(readErr, platform.ErrWouldBlock) {
			return moved, false, nil
		}
		if errors.Is(readErr, io.EOF) {
			return moved, false, r.finishReadEOF(d, up)
		}
		if readErr != nil {
			return moved, false, readErr
		}
		return moved, false, io.ErrNoProgress
	}
	return moved, true, nil
}

func (r *readyRelay) step(scratch *relayScratch) {
	r.waitBuffer = false
	if r.cancelled.Load() || r.ctx.Err() != nil {
		r.close(true)
		return
	}
	up, err := r.direction(&r.up, true, scratch)
	if err != nil {
		r.close(true)
		return
	}
	down, err := r.direction(&r.down, false, scratch)
	if err != nil {
		r.close(true)
		return
	}
	if r.up.finished && r.down.finished {
		r.close(false)
		return
	}
	if err := r.watch.Arm(!r.waitBuffer && !r.down.finished && !r.down.blocked && !r.down.paused && !down, r.up.blocked && !up); err != nil {
		r.close(true)
		return
	}
	if up || down {
		r.notify()
	}
}
