package lifecycle

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/engine/supervisor"
)

func TestNativeHealthLifecycleDeadlines(t *testing.T) {
	for _, state := range []string{"starting", "stopping"} {
		t.Run(state, func(t *testing.T) {
			var h nativeForwardingHealth
			now := time.Unix(100, 0)
			bound := map[string]time.Duration{"starting": nativeStartBound, "stopping": nativeStopBound}[state]
			if err := h.lifecycle(state, now); err != nil {
				t.Fatal(err)
			}
			if err := h.lifecycle(state, now.Add(bound-time.Nanosecond)); err != nil {
				t.Fatal("legitimate lifecycle operation killed", err)
			}
			// Neither a full forwarding window nor an overloaded PC is a
			// reason to wait for a transition that overran its own bound.
			pc := newWatchedPC(t)
			pc.busy, pc.h.state, pc.h.since = 1, state, pc.now.Add(-bound)
			var timeout *nativeTransitionTimeout
			if err := pc.h.stateAnswered(supervisor.Message{State: state}); !errors.As(err, &timeout) {
				t.Fatal("lifecycle hang was given another forwarding window", err)
			}
			if err := h.lifecycle("on", now.Add(bound)); err != nil {
				t.Fatal(err)
			}
			if err := h.lifecycle(state, now.Add(2*bound)); err != nil {
				t.Fatal("old transition deadline leaked", err)
			}
		})
	}
}

func TestNativeHealthIdleErrorSurvivesControlBackoff(t *testing.T) {
	var h nativeForwardingHealth
	now := time.Unix(100, 0)
	for second := 0; second <= 90; second++ {
		if err := h.lifecycle("error", now.Add(time.Duration(second)*time.Second)); err != nil {
			t.Fatal("idle configuration error counted as engine failure", second, err)
		}
	}
}

func TestNativeHealthRefreshesEveryForwardingGeneration(t *testing.T) {
	var h nativeForwardingHealth
	state := supervisor.Message{Index: 12, Port: 1234, Started: 1, Epoch: 1}
	calls := 0
	bind := func(index int, port uint16) error {
		calls++
		if index != state.Index || port != state.Port {
			t.Fatal("stale target")
		}
		return nil
	}
	for _, change := range []func(){func() {}, func() { state.Port++ }, func() { state.Index++ }, func() { state.Started++ }, func() { state.Epoch++ }, func() { h.index = 0; h.port = 0 }} {
		change()
		before := calls
		if err := h.target(state, bind); err != nil {
			t.Fatal(err)
		}
		if calls != before+1 {
			t.Fatal("new start did not reconnect")
		}
		if err := h.target(state, bind); err != nil || calls != before+1 {
			t.Fatal("unchanged target reconnected", err)
		}
	}
	state.Port++
	if h.target(state, func(int, uint16) error { return errors.New("bind failed") }) == nil || h.port == state.Port {
		t.Fatal("failed bind cached")
	}
}

// watchedPC runs the self-test against an imaginary engine on an imaginary PC,
// in imaginary time. Its engine answers each test after a delay, or never.
type watchedPC struct {
	h       *nativeForwardingHealth
	now     time.Time
	busy    float64 // share of the processors in use
	waiting float64 // share of the time something waits for memory

	card, question time.Duration            // how long each answer takes; negative: none comes
	loses          func(number uint64) bool // packets that never come back
	coming         []comingAnswer
	seen           uint64 // the newest test an answer was planned for
	mostOpen       int
	load           pcLoad
	raised         bool // whether the host has the engine go first now
}

type comingAnswer struct {
	due    time.Time
	number uint64
	card   bool
}

type nothingWritten struct{}

func (nothingWritten) Write(b []byte) (int, error) { return len(b), nil }
func (nothingWritten) Close() error                { return nil }

func newWatchedPC(t *testing.T) *watchedPC {
	silent, held := io.Pipe()
	t.Cleanup(func() { held.Close() })
	channel := &nativeHostChannel{Channel: supervisor.NewChannel(silent, nothingWritten{})}
	t.Cleanup(channel.Close)
	// The packets go to a socket of this test. On a PC that runs Net Switch
	// the card's own address would reach the real one.
	sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sink.Close() })
	socket, err := net.DialUDP("udp4", nil, sink.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	began := time.Unix(1000, 0)
	pc := &watchedPC{now: began, load: pcLoad{at: began}}
	pc.h = &nativeForwardingHealth{channel: channel, socket: socket, aim: func(int, uint16) error { return nil },
		now: func() time.Time { return pc.now }, load: func() pcLoad { return pc.load }, loaded: true, index: 1, port: 1}
	return pc
}

const step = 50 * time.Millisecond

func (pc *watchedPC) pass(d time.Duration) {
	pc.now = pc.now.Add(d)
	pc.load.at = pc.now
	pc.load.total += uint64(d)
	pc.load.idle += uint64(float64(d) * (1 - pc.busy))
	pc.load.waiting += time.Duration(float64(d) * pc.waiting)
}

// run lets time pass until the engine is ended or the time is over, and
// returns how long it lived and why it was ended.
func (pc *watchedPC) run(length time.Duration) (lived time.Duration, verdict error) {
	began, round := pc.now, pc.now
	for pc.now.Sub(began) < length {
		for len(pc.coming) != 0 && !pc.coming[0].due.After(pc.now) {
			answer := pc.coming[0]
			pc.coming = pc.coming[1:]
			if answer.card {
				pc.h.cardAnswered(answer.number)
			} else if err := pc.h.stateAnswered(supervisor.Message{Seq: answer.number, State: "on", Index: 1, Port: 1}); err != nil {
				return pc.now.Sub(began), err
			}
		}
		if !round.After(pc.now) {
			next, verdict := pc.h.round(context.Background())
			if verdict != nil {
				return pc.now.Sub(began), verdict
			}
			round = pc.now.Add(next)
			pc.plan(pc.h.question.open, pc.question, false)
			pc.plan(pc.h.card.open, pc.card, true)
			pc.seen = pc.h.serial
			pc.mostOpen = max(pc.mostOpen, len(pc.h.question.open))
		}
		pc.raised = pc.h.raised()
		pc.pass(step)
	}
	return length, nil
}

func (pc *watchedPC) plan(open []question, delay time.Duration, card bool) {
	for _, q := range open {
		lost := card && pc.loses != nil && pc.loses(q.number)
		if q.number > pc.seen && delay >= 0 && !lost {
			pc.coming = append(pc.coming, comingAnswer{pc.now.Add(delay), q.number, card})
		}
	}
	slices.SortStableFunc(pc.coming, func(a, b comingAnswer) int { return a.due.Compare(b.due) })
}

const (
	never = -time.Second
	// The window, the last look, and the second until the next test is due.
	endedBy = answerLimit + 250*time.Millisecond + time.Second + step
)

// 2026-11-23, 12-09 and 12-24: the PC was at 100% and the engine answered
// every test, only seconds late. It was ended all three times.
func TestSelfTestTellsASlowPCFromABrokenEngine(t *testing.T) {
	for _, test := range []struct {
		name           string
		card, question time.Duration
		busy           float64
		ended          string // what the log says about it; empty: it lives
	}{
		{"answers at once", 0, 0, 0, ""},
		{"answers at once on a full PC", 0, 0, 1, ""},
		{"just in time on a PC with time", 2900 * time.Millisecond, 2900 * time.Millisecond, 0, ""},
		{"5 s late on a full PC", 5 * time.Second, 5 * time.Second, 1, ""},
		{"17 s late on a full PC", 17 * time.Second, 17 * time.Second, 1, ""},
		{"5 s late on a PC with time", 5 * time.Second, 5 * time.Second, 0.5, "either half"},
		{"5 s late just below overloaded", 5 * time.Second, 5 * time.Second, 0.89, "either half"},
		{"packets late on a PC with time", 5 * time.Second, 0, 0.5, "through the card"},
		{"process slow on a PC with time", 0, 5 * time.Second, 0.5, "private question"},
		{"too late even for a full PC", 25 * time.Second, 25 * time.Second, 1, "either half"},
		{"silent on a full PC", never, never, 1, "either half"},
		{"silent on a PC with time", never, never, 0, "either half"},
		{"packets stuck on a full PC", never, 0, 1, "through the card"},
		{"packets stuck on a PC with time", never, 0, 0, "through the card"},
		{"process stuck on a full PC", 0, never, 1, "private question"},
	} {
		t.Run(test.name, func(t *testing.T) {
			pc := newWatchedPC(t)
			pc.card, pc.question, pc.busy = test.card, test.question, test.busy
			lived, verdict := pc.run(2 * time.Minute)
			if pc.mostOpen > 1 {
				t.Fatalf("%d private questions waited at once; the child ends its channel at eight", pc.mostOpen)
			}
			if test.ended == "" {
				if verdict != nil {
					t.Fatalf("ended after %s: %v", lived, verdict)
				}
				return
			}
			if verdict == nil || !strings.HasPrefix(verdict.Error(), "routing engine health check failed continuously for 18s (cpu ") || !strings.Contains(verdict.Error(), test.ended) {
				t.Fatalf("lived %s, ended with %v; want it ended for %q", lived, verdict, test.ended)
			}
			if lived < answerLimit || lived > endedBy {
				t.Fatalf("ended after %s, not between %s and %s", lived, answerLimit, endedBy)
			}
		})
	}
}

// 2026-12-25: programs that ranked above the engine kept it off a full PC's
// processors. Apps' packets took up to 20 s through it, and it was ended 11
// times in 40 minutes although nothing was wrong with it.
func TestAnEngineThatThePCHoldsUpGoesFirst(t *testing.T) {
	const aFifth = 200 * time.Millisecond
	for _, test := range []struct {
		name           string
		card, question time.Duration
		busy           float64
		raised         bool
	}{
		{"answers at once on a full PC", 0, 0, 1, false},
		{"in 50 ms on a full PC", step, step, 1, false},
		{"packets take a fifth of a second on a full PC", aFifth, 0, 1, true},
		{"the process takes a fifth of a second on a full PC", 0, aFifth, 1, true},
		{"nothing comes yet on a full PC", never, never, 1, true},
		{"a fifth of a second on a PC with time", aFifth, aFifth, 0.5, false},
		{"nothing comes yet on a PC with time", never, never, 0.5, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			pc := newWatchedPC(t)
			pc.card, pc.question, pc.busy = test.card, test.question, test.busy
			if _, verdict := pc.run(5 * time.Second); verdict != nil || pc.raised != test.raised {
				t.Fatalf("goes first: %t, want %t (%v)", pc.raised, test.raised, verdict)
			}
		})
	}

	// Going first it answers at once, which says nothing about the PC. It goes
	// back among the others when the PC had time to spare for ten seconds.
	pc := newWatchedPC(t)
	pc.card, pc.busy = aFifth, 1
	pc.run(5 * time.Second)
	pc.card = 0
	if pc.run(time.Minute); !pc.raised {
		t.Fatal("back among the others while the PC is as full as before")
	}
	pc.busy = 0.5
	if pc.run(5 * time.Second); !pc.raised {
		t.Fatal("back among the others after five seconds")
	}
	if pc.run(15 * time.Second); pc.raised {
		t.Fatal("still first on a PC with time")
	}
	pc.h.loaded = false
	if !pc.h.raised() {
		t.Fatal("without traffic it always goes first")
	}
}

// 2026-12-25, a Linux machine out of memory with a slow disk: the processors
// were 11% busy, and healthy answers came up to 13.5 s late, because the
// engine's own memory had to come back from the disk first.
func TestSelfTestForgivesAPCThatWaitsForMemory(t *testing.T) {
	pc := newWatchedPC(t)
	pc.card, pc.question, pc.busy, pc.waiting = 13*time.Second, 13*time.Second, 0.11, 0.56
	if lived, verdict := pc.run(2 * time.Minute); verdict != nil {
		t.Fatalf("ended after %s: %v", lived, verdict)
	}
	pc.waiting = 0.2 // it swaps a little, as many do
	if lived, verdict := pc.run(time.Minute); verdict == nil || lived > endedBy+pc.card {
		t.Fatalf("still alive after %s: %v", lived, verdict)
	}
}

// The same slowness that is forgiven while the PC is overloaded ends the
// engine once the PC has time again.
func TestSelfTestEndsASlowEngineOnceThePCHasTime(t *testing.T) {
	pc := newWatchedPC(t)
	pc.card, pc.question, pc.busy = 6*time.Second, 6*time.Second, 1
	if lived, verdict := pc.run(time.Minute); verdict != nil {
		t.Fatalf("ended after %s of overload: %v", lived, verdict)
	}
	pc.busy = 0.3
	lived, verdict := pc.run(time.Minute)
	if verdict == nil || lived > endedBy+pc.card {
		t.Fatalf("still alive %s after the overload ended: %v", lived, verdict)
	}
}

func TestSelfTestEndsAnEngineThatHangsUnderLoadInTime(t *testing.T) {
	for _, late := range []time.Duration{0, 2 * time.Second} {
		pc := newWatchedPC(t)
		pc.card, pc.question, pc.busy = late, late, 1
		if lived, verdict := pc.run(time.Minute); verdict != nil {
			t.Fatalf("ended after %s: %v", lived, verdict)
		}
		pc.card, pc.question = never, never
		pc.coming = nil
		if lived, verdict := pc.run(time.Minute); verdict == nil || lived > endedBy {
			t.Fatalf("hung after answers %s late: ended after %s with %v", late, lived, verdict)
		}
	}
}

// Every test is one packet without a repeat, so losing some is ordinary.
func TestSelfTestForgivesLostPackets(t *testing.T) {
	pc := newWatchedPC(t)
	pc.loses = func(number uint64) bool { return number%20 != 0 }
	lived, verdict := pc.run(2 * time.Minute)
	if verdict != nil || pc.h.passes < 10 || pc.h.failures < 90 {
		t.Fatalf("after %s: %v, passes=%d failures=%d", lived, verdict, pc.h.passes, pc.h.failures)
	}
}

// What was asked before routing restarted, or before it was given another
// port, must not vouch for what runs now.
func TestSelfTestIgnoresAnswersFromEarlierForwarding(t *testing.T) {
	aimed := func(int, uint16) error { return nil }
	for name, change := range map[string]func(*supervisor.Message){
		"restarted in the same process": func(m *supervisor.Message) { m.Started++ },
		"another port":                  func(m *supervisor.Message) { m.Port++ },
		"another card":                  func(m *supervisor.Message) { m.Index++ },
	} {
		t.Run(name, func(t *testing.T) {
			pc := newWatchedPC(t)
			state := supervisor.Message{State: "on", Index: 1, Port: 1, Started: 1, Epoch: 1}
			if err := pc.h.target(state, aimed); err != nil {
				t.Fatal(err)
			}
			pc.h.ask(context.Background(), pc.h.at())
			old := pc.h.serial
			change(&state)
			if err := pc.h.target(state, aimed); err != nil {
				t.Fatal(err)
			}
			if pc.h.cardAnswered(old) || pc.h.passes != 0 {
				t.Fatal("an answer to the old forwarding vouched for the new one")
			}
			pc.h.ask(context.Background(), pc.h.at())
			if !pc.h.cardAnswered(pc.h.serial) || pc.h.cardAnswered(pc.h.serial) {
				t.Fatal("the new forwarding's own answer must count, once")
			}
		})
	}
	// Control attaching again changes the epoch, not the forwarding.
	pc := newWatchedPC(t)
	state := supervisor.Message{State: "on", Index: 1, Port: 1, Started: 1, Epoch: 1}
	if err := pc.h.target(state, aimed); err != nil {
		t.Fatal(err)
	}
	pc.h.ask(context.Background(), pc.h.at())
	state.Epoch++
	if err := pc.h.target(state, aimed); err != nil {
		t.Fatal(err)
	}
	if pc.h.card.owed.number == 0 || !pc.h.cardAnswered(pc.h.serial) {
		t.Fatal("Control attaching again restarted the engine's window")
	}
}

// A PC that slept between two rounds did not give the engine that time, and
// the notice of it may come later than the next round.
func TestSelfTestDoesNotCountStandby(t *testing.T) {
	pc := newWatchedPC(t)
	pc.card, pc.question = never, never
	if lived, verdict := pc.run(10 * time.Second); verdict != nil {
		t.Fatalf("ended after %s: %v", lived, verdict)
	}
	pc.now = pc.now.Add(8 * time.Hour)
	if _, verdict := pc.run(2 * step); verdict != nil {
		t.Fatal("eight hours asleep were held against the engine:", verdict)
	}
	pc.h.restart() // the notice
	lived, verdict := pc.run(time.Minute)
	if verdict == nil || lived < answerLimit || lived > endedBy {
		t.Fatalf("after waking, a silent engine was ended after %s with %v", lived, verdict)
	}
}

// An answer that arrived while this process was itself stopped is taken
// before a verdict is reached.
func TestSelfTestLooksOnceMoreBeforeTheVerdict(t *testing.T) {
	pc := newWatchedPC(t)
	pc.card, pc.question = never, never
	var number uint64
	for pc.now.Sub(time.Unix(1000, 0)) < answerLimit {
		if _, verdict := pc.h.round(context.Background()); verdict != nil {
			t.Fatal(verdict)
		}
		number = pc.h.serial
		pc.pass(time.Second)
	}
	next, verdict := pc.h.round(context.Background())
	if verdict != nil || next != 250*time.Millisecond {
		t.Fatalf("no last look: next=%s verdict=%v", next, verdict)
	}
	pc.pass(next)
	if !pc.h.cardAnswered(number) {
		t.Fatal("the waiting answer did not count")
	}
	pc.h.question.owed = question{}
	if next, verdict = pc.h.round(context.Background()); verdict != nil || next != time.Second {
		t.Fatalf("ended in spite of the answer: next=%s verdict=%v", next, verdict)
	}
}

// Until this line existed, no log could tell whether an ended engine had
// answered late or not at all.
func TestSelfTestSaysWhetherAnswersWereLateOrLost(t *testing.T) {
	pc := newWatchedPC(t)
	pc.card, pc.busy = 5*time.Second, 0.4
	if lived, verdict := pc.run(time.Minute); verdict == nil {
		t.Fatal("alive after", lived)
	}
	said := pc.h.describe()
	for _, want := range []string{"tests through the card: newest answered one sent 5.", "answered too late", "slowest answer 5.0s", "private questions: newest answered one sent 1."} {
		if !strings.Contains(said, want) {
			t.Fatalf("%q is missing from %q", want, said)
		}
	}
	if pc.h.card.late < 10 || pc.h.card.lost != 0 {
		t.Fatalf("late=%d lost=%d", pc.h.card.late, pc.h.card.lost)
	}
	pc = newWatchedPC(t)
	pc.card = never
	if lived, verdict := pc.run(time.Minute); verdict == nil {
		t.Fatal("alive after", lived)
	}
	if said := pc.h.describe(); !strings.Contains(said, "tests through the card: none answered yet, 0 answered too late, 18 not answered") {
		t.Fatal(said)
	}
	if pc.h.failures < 18 {
		t.Fatal("the outcome leaves out the tests nobody answered:", pc.h.failures)
	}
}
