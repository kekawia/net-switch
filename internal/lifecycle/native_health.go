package lifecycle

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/kekawia/net-switch/internal/engine/supervisor"
)

// nativeForwardingHealth asks the forwarding child both halves of its
// self-test and takes the answers; selfTest judges them.
type nativeForwardingHealth struct {
	socket  *net.UDPConn
	aim     func(index int, port uint16) error // points the socket at the card
	channel *nativeHostChannel
	key     [32]byte
	now     func() time.Time
	load    func() pcLoad

	clock            awakeTime
	serial           uint64 // of the newest test, whichever half
	question, card   selfTest
	starved          starvation
	lastLook         bool
	aimErr, sendErr  error // why the newest packet did not leave, for the log
	passes, failures uint64

	loaded  bool // forwarding is on, so packets are tested too
	index   int
	port    uint16
	started int64
	epoch   uint64
	state   string
	since   time.Time
}

func (h *nativeForwardingHealth) target(state supervisor.Message, bind func(int, uint16) error) error {
	if h.index == state.Index && h.port == state.Port && h.started == state.Started && h.epoch == state.Epoch {
		return nil
	}
	if err := bind(state.Index, state.Port); err != nil {
		return err
	}
	if h.index != state.Index || h.port != state.Port || h.started != state.Started {
		h.card.forget() // what earlier forwarding answers says nothing about this one
	}
	h.index, h.port, h.started, h.epoch = state.Index, state.Port, state.Started, state.Epoch
	return nil
}

// Registrar startup alone may consume 15 s. Routing startup gets another
// 20 s for setup/rollback; stopping has its own 20 s grace, never a health
// verdict. The host then uses the verified termination and cleanup budget.
const nativeStartBound = 35 * time.Second
const nativeStopBound = 20 * time.Second

type nativeTransitionTimeout struct{ state string }

func (e *nativeTransitionTimeout) Error() string {
	return "native lifecycle deadline exceeded: " + e.state
}
func (h *nativeForwardingHealth) lifecycle(state string, now time.Time) error {
	if h.state != state {
		h.state, h.since = state, now
	}
	bound := time.Duration(0)
	switch state {
	case "starting":
		bound = nativeStartBound
	case "stopping":
		bound = nativeStopBound
	case "off", "on", "error": // a live lease permits idle config-error recovery
	default:
		return fmt.Errorf("unknown native lifecycle state %q", state)
	}
	if bound != 0 && now.Sub(h.since) >= bound {
		return &nativeTransitionTimeout{state}
	}
	return nil
}

func (h *nativeForwardingHealth) at() time.Duration { return h.clock.look(h.now()) }

// restart gives every limit its full time again, around a standby.
func (h *nativeForwardingHealth) restart() {
	at := h.at()
	h.question.restart(at)
	h.card.restart(at)
	h.state = ""
}

// raised reports whether the child should run above normal priority now: while
// it carries no traffic, so while routing is turned on or off, and while an
// overloaded PC keeps it from its work.
func (h *nativeForwardingHealth) raised() bool {
	at := h.at()
	card, question := h.card.starving(at, h.load), h.question.starving(at, h.load)
	return h.starved.look(card || question, at, h.load()) || !h.loaded
}

// round is run once a second. It reaches a verdict on a child that owes an
// answer for too long, and otherwise asks again. next is when to run it again.
func (h *nativeForwardingHealth) round(ctx context.Context) (next time.Duration, verdict error) {
	at := h.at()
	if !h.card.overdue(at) && !h.question.overdue(at) {
		h.lastLook = false
		h.ask(ctx, at)
		return time.Second, nil
	}
	if !h.lastLook {
		// Answers may be waiting, if this process was itself stopped until now.
		h.lastLook = true
		return 250 * time.Millisecond, nil
	}
	h.failures += uint64(len(h.card.open) + len(h.question.open))
	owed, silent := h.card.owed, "through the card"
	if h.question.overdue(at) {
		owed, silent = h.question.owed, "to the private question"
		if h.card.overdue(at) {
			silent = "to either half"
		}
	}
	return 0, fmt.Errorf("routing engine health check failed continuously for %s (%s): no answer in time %s", answerLimit, loadSince(owed.load), silent)
}

// ask sends this second's tests: the private question, unless the last one is
// still open (the child closes its private queue once eight wait in it), and,
// while forwarding is loaded, a packet through the card.
func (h *nativeForwardingHealth) ask(ctx context.Context, at time.Duration) {
	test := question{asked: at, load: h.load()}
	if len(h.question.open) == 0 {
		h.serial++
		test.number = h.serial
		h.question.ask(test)
		// A channel that no longer sends leaves the question unanswered.
		_ = h.channel.Send(ctx, supervisor.Message{Kind: "state", Seq: h.serial})
	}
	if h.loaded {
		h.serial++
		test.number = h.serial
		h.card.ask(test)
		if h.sendErr = h.aimErr; h.sendErr == nil {
			var packet [40]byte
			copy(packet[:], h.key[:])
			binary.BigEndian.PutUint64(packet[32:], h.serial)
			_, h.sendErr = h.socket.Write(packet[:])
		}
	}
}

// receive hands over the number of every test packet that comes back.
func (h *nativeForwardingHealth) receive(ctx context.Context, returned chan<- uint64) {
	var packet [41]byte
	for {
		n, from, err := h.socket.ReadFromUDPAddrPort(packet[:])
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			// Such as Linux's "connection refused" while routing stops. One
			// that stays must not keep a processor busy.
			select {
			case <-ctx.Done():
				return
			case <-time.After(100 * time.Millisecond):
			}
			continue
		}
		if n != 40 || from.Addr() != netip.AddrFrom4([4]byte{198, 18, 0, 2}) || !bytes.Equal(packet[:32], h.key[:]) {
			continue
		}
		select {
		case returned <- binary.BigEndian.Uint64(packet[32:40]):
		case <-ctx.Done():
			return
		}
	}
}

// cardAnswered takes a test packet that came back and reports whether it counts.
func (h *nativeForwardingHealth) cardAnswered(number uint64) bool {
	counts, missed := h.card.answer(number, h.at(), h.load)
	h.failures += uint64(missed)
	if counts {
		h.passes++
	}
	return counts
}

// stateAnswered takes the child's answer to the private question.
func (h *nativeForwardingHealth) stateAnswered(state supervisor.Message) error {
	_, missed := h.question.answer(state.Seq, h.at(), h.load)
	h.failures += uint64(missed)
	effective := state.State
	if effective == "on" && (state.Index <= 0 || state.Port == 0) {
		effective = "starting"
	}
	if err := h.lifecycle(effective, h.now()); err != nil {
		return err
	}
	h.loaded = effective == "on"
	if !h.loaded { // no capture or forwarding to exercise
		h.index, h.port = 0, 0
		h.card.forget()
		return nil
	}
	// A socket that can't be aimed leaves the packets unanswered, and the next
	// answer tries again.
	h.aimErr = h.target(state, h.aim)
	return nil
}

func aimHealthSocket(socket *net.UDPConn) func(int, uint16) error {
	return func(index int, port uint16) error {
		raw, err := socket.SyscallConn()
		if err != nil {
			return err
		}
		if err := bindHealthSocket(raw, index); err != nil {
			return err
		}
		return connectHealthSocket(raw, port)
	}
}

// describe is the log's second line about a child that was ended.
func (h *nativeForwardingHealth) describe() string {
	at := h.at()
	text := "tests through the card: " + h.card.describe(at) + "; private questions: " + h.question.describe(at)
	if h.sendErr != nil {
		text += "; the newest packet did not leave: " + h.sendErr.Error()
	}
	return text
}

// slowest is the slowest answer of either half since the last health line.
func (h *nativeForwardingHealth) slowest() time.Duration {
	slowest := max(h.card.slowest, h.question.slowest)
	h.card.slowest, h.question.slowest = 0, 0
	return slowest
}
