package udp

import (
	"errors"
	"net"
	"runtime"
	"sync"
	"time"

	"github.com/kekawia/net-switch/internal/engine/flowapi"
	"github.com/kekawia/net-switch/internal/engine/limit"
	"github.com/kekawia/net-switch/internal/engine/platform"
)

// Only setup uses a per-session goroutine. Idle native sessions live in the
// readiness poller; bounded shared workers own all subsequent I/O and teardown.
type udpWorkers struct {
	mu         sync.Mutex
	head, tail *readySession
	wake       chan struct{}
	stop       chan struct{}
	wg         sync.WaitGroup
}

type readySession struct {
	s                           *session
	socket                      platform.ReadyUDP
	watch                       platform.Readiness
	next                        *readySession
	initializing, queued, again bool      // workers.mu
	finished                    bool      // workers.mu
	pending                     *datagram // worker only
	readAfter                   time.Time // worker only
	backoff                     time.Duration
}

func newUDPWorkers() *udpWorkers {
	count := min(4, max(1, runtime.GOMAXPROCS(0)/2))
	w := &udpWorkers{wake: make(chan struct{}, count), stop: make(chan struct{})}
	for range count {
		w.wg.Go(w.run)
	}
	return w
}

func (s *session) startReady(socket platform.ReadyUDP) bool {
	r := &readySession{s: s, socket: socket, initializing: true}
	// Serialize Watch installation with close. An adapter may register OS
	// resources inside Watch, so even setup cancellation must detach before
	// closing its socket. Readiness callbacks take only the worker queue lock.
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return false
	}
	wake := r.notify
	s.up.Call, s.down.Call = wake, wake
	watch, err := socket.Watch(wake)
	if err != nil {
		s.mu.Unlock()
		s.n.ReadErrors.Add(1)
		return false
	}
	r.watch = watch
	s.cancel = nil
	s.ready.Store(r)
	s.mu.Unlock()
	s.ticket.SetCancel(s.close)
	w := s.n.io
	w.mu.Lock()
	r.initializing = false
	w.mu.Unlock()
	r.notify()
	return true
}

func (r *readySession) notify() {
	w := r.s.n.io
	w.mu.Lock()
	defer w.mu.Unlock()
	if r.finished {
		return
	}
	if r.initializing || r.queued {
		r.again = true
		return
	}
	r.queued = true
	w.append(r)
}

func (w *udpWorkers) append(r *readySession) {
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

func (w *udpWorkers) run() {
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
			r.step()
			w.mu.Lock()
			if r.again && !r.finished {
				w.append(r)
			} else {
				r.queued = false
			}
			w.mu.Unlock()
			runtime.Gosched()
		}
	}
}

func (r *readySession) finish() {
	s := r.s
	w := s.n.io
	w.mu.Lock()
	r.finished = true
	w.mu.Unlock()
	r.watch.Detach()
	s.close()
	r.socket.Close()
	s.up.Leave()
	s.down.Leave()
	if r.pending != nil {
		s.n.control.ReleasePending(r.pending.bytes)
		r.pending = nil
	}
	s.ticket.Close()
	s.n.wg.Done()
}

// outcome is how one way's share of a step ended.
type outcome int

const (
	ran     outcome = iota // moved what there was, or a bounded amount
	blocked                // the socket takes no more now
	paused                 // not its turn under the app's limit: it will be called
	ended                  // the session is over
)

// takeTurn moves one way's datagrams: up to what the app's limit lets through
// now, or limit.Most bytes.
func takeTurn(way *limit.Allowance, t *limit.Turn, move func(budget int) (int, outcome)) outcome {
	budget := way.Ask(t)
	if budget == 0 {
		return paused
	}
	moved, how := move(budget)
	way.Pay(t, moved)
	return how
}

func (r *readySession) step() {
	s := r.s
	s.mu.Lock()
	closed, waiting := s.closed, r.pending != nil || len(s.queue) != 0
	s.mu.Unlock()
	if closed || s.n.ctx.Err() != nil {
		r.finish()
		return
	}
	app := flowapi.LimitOf(s.ticket)
	sent := ran
	if waiting {
		sent = takeTurn(app.Way(true), &s.up, r.send)
	}
	if sent == ended {
		r.finish()
		return
	}
	down := app.Way(false)
	s.holdReplies(down.Queue())
	received := takeTurn(down, &s.down, r.receive)
	if received == ended {
		r.finish()
		return
	}
	if err := r.watch.Arm(received != paused && !time.Now().Before(r.readAfter), sent == blocked); err != nil {
		r.finish()
		return
	}
	s.mu.Lock()
	more := len(s.queue) != 0 || s.closed
	s.mu.Unlock()
	if more && sent == ran {
		r.notify()
	}
}

func (r *readySession) send(budget int) (sent int, how outcome) {
	s, n := r.s, r.s.n
	for range 32 {
		if sent >= budget {
			break
		}
		d, sessionOwner, fresh := s.next(r.pending)
		r.pending = d
		if d == nil {
			break
		}
		if validator, ok := n.owners.(platform.ProvenanceDatagramValidator); ok {
			switch validator.ValidateUDPDatagram(sessionOwner, d.provenance) {
			case platform.DatagramDrop:
				n.Dropped.Add(1)
				n.control.ReleasePending(d.bytes)
				r.pending = nil
				continue
			case platform.DatagramInvalidateOwner:
				n.Dropped.Add(1)
				n.control.ReleasePending(d.bytes)
				r.pending = nil
				return sent, ended
			}
		}
		if fresh {
			written, err := r.socket.TryWriteTo(d.payload, d.destination, d.df)
			if errors.Is(err, platform.ErrWouldBlock) {
				return sent, blocked
			}
			if err == nil {
				sent += written
				s.ticket.Add(uint64(written), 0)
				s.mu.Lock()
				s.last = n.now()
				s.mu.Unlock()
			} else if errors.Is(err, platform.ErrDatagramDropped) {
				n.Dropped.Add(1)
			} else if n.control.AllowReject(sessionOwner.AppID) {
				var big *platform.TooBig
				var mtu uint32
				if errors.As(err, &big) {
					mtu = big.MTU
				}
				n.refuseDatagram(s.source, d.destination, d.payload, d.original, mtu, "send", "ready-send")
			}
		} else {
			n.Dropped.Add(1)
		}
		n.control.ReleasePending(d.bytes)
		r.pending = nil
	}
	return sent, ran
}

func (r *readySession) receive(budget int) (received int, how outcome) {
	s, n := r.s, r.s.n
	for i := 0; i < 32 && received < budget && !time.Now().Before(r.readAfter); i++ {
		reply, err := s.readAvailable(r.socket.TryReadFrom)
		if errors.Is(err, platform.ErrWouldBlock) {
			r.backoff = 0
			break
		}
		if errors.Is(err, net.ErrClosed) {
			return received, ended
		}
		if err != nil {
			switch {
			case errors.Is(err, errReplyBudget):
				n.Dropped.Add(1)
			case platform.IsTooBig(err):
				n.Oversize.Add(1)
			default:
				n.ReadErrors.Add(1)
			}
			r.backoff = min(100*time.Millisecond, max(time.Millisecond, r.backoff*2))
			r.readAfter = time.Now().Add(r.backoff)
			time.AfterFunc(r.backoff, r.notify)
			break
		}
		r.backoff = 0
		received += reply.size
		s.mu.Lock()
		fresh := !s.closed && n.now().Sub(s.validated) < IdentityMaxAge
		s.mu.Unlock()
		if !fresh {
			reply.release()
			n.Dropped.Add(1)
		} else if n.out.SendBatch(reply.packets, reply.release) {
			s.ticket.Add(0, uint64(reply.size))
			s.mu.Lock()
			s.last = n.now()
			s.mu.Unlock()
		} else {
			n.Dropped.Add(1)
		}
	}
	return received, ran
}
