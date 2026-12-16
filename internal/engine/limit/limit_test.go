package limit

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// mover is a connection with endless data: every call moves what it is let.
type mover struct {
	a     *Allowance
	turn  Turn
	wake  chan struct{}
	moved atomic.Int64
	share int // of each load, in percent
}

func newMover(a *Allowance) *mover {
	m := &mover{a: a, wake: make(chan struct{}, 1), share: 100}
	m.turn.Call = func() {
		select {
		case m.wake <- struct{}{}:
		default:
		}
	}
	return m
}

func (m *mover) run(ctx context.Context) {
	defer m.turn.Leave()
	for ctx.Err() == nil {
		n := m.a.Ask(&m.turn)
		if n == 0 {
			select {
			case <-m.wake:
			case <-ctx.Done():
			}
			continue
		}
		n = n * m.share / 100
		m.moved.Add(int64(n))
		m.a.Pay(&m.turn, n)
		if m.a.rate0() {
			time.Sleep(time.Millisecond) // or it would spin
		}
	}
}

func (a *Allowance) rate0() bool { a.mu.Lock(); defer a.mu.Unlock(); return a.rate == 0 }

func within(t *testing.T, what string, got, want int64, percent int64) {
	t.Helper()
	if got < want-want*percent/100 || got > want+want*percent/100 {
		t.Errorf("%s: %d, want %d within %d%%", what, got, want, percent)
	}
}

func TestLimitIsHeldAndSharedEvenly(t *testing.T) {
	for _, tc := range []struct {
		rate        int64
		connections int
	}{{10 << 10, 1}, {10 << 10, 5}, {1 << 20, 1}, {1 << 20, 64}, {25 << 20, 16}, {250 << 20, 4}} {
		synctest.Test(t, func(t *testing.T) {
			a := &Allowance{}
			a.Set(tc.rate)
			ctx, stop := context.WithCancel(t.Context())
			var wg sync.WaitGroup
			movers := make([]*mover, tc.connections)
			for i := range movers {
				movers[i] = newMover(a)
				wg.Go(func() { movers[i].run(ctx) })
			}
			time.Sleep(20 * time.Second)
			stop()
			wg.Wait()
			var total int64
			for _, m := range movers {
				n := m.moved.Load()
				total += n
				within(t, "one connection's share", n, tc.rate*20/int64(tc.connections), 12)
			}
			within(t, "all connections", total, tc.rate*20, 2)
			if a.holder != nil || a.waiting.Len() != 0 {
				t.Errorf("left behind: holder %v, %d waiting", a.holder, a.waiting.Len())
			}
		})
	}
}

// A connection that is let in with little or nothing to move hands the rest of
// its time on, so the others still reach the whole limit.
func TestEmptyTurnsCostNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &Allowance{}
		a.Set(1 << 20)
		ctx, stop := context.WithCancel(t.Context())
		var wg sync.WaitGroup
		busy, small := newMover(a), newMover(a)
		small.share = 1
		wg.Go(func() { busy.run(ctx) })
		wg.Go(func() { small.run(ctx) })
		time.Sleep(10 * time.Second)
		stop()
		wg.Wait()
		within(t, "both", busy.moved.Load()+small.moved.Load(), 10<<20, 2)
		if busy.moved.Load() < 9<<20 {
			t.Errorf("busy connection moved %d", busy.moved.Load())
		}
	})
}

func TestQuietAppStartsWithoutABurst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &Allowance{}
		a.Set(1 << 20)
		time.Sleep(time.Hour)
		ctx, stop := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer stop()
		m := newMover(a)
		m.run(ctx)
		// A tenth of a second, what it may save up, and one load.
		if most := int64(1<<20)/10 + int64(1<<20)/40 + int64(a.Load()); m.moved.Load() > most {
			t.Errorf("moved %d in 100 ms, want at most %d", m.moved.Load(), most)
		}
	})
}

func TestLimitChangesWhileConnectionsWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &Allowance{}
		a.Set(10 << 10)
		ctx, stop := context.WithCancel(t.Context())
		var wg sync.WaitGroup
		movers := []*mover{newMover(a), newMover(a), newMover(a)}
		for _, m := range movers {
			wg.Go(func() { m.run(ctx) })
		}
		total := func() (n int64) {
			for _, m := range movers {
				n += m.moved.Load()
			}
			return n
		}
		second := func(what string, rate int64) {
			t.Helper()
			before := total()
			time.Sleep(10 * time.Second)
			within(t, what, total()-before, rate*10, 5)
		}
		second("slow", 10<<10)
		a.Set(5 << 20)
		second("raised", 5<<20)
		a.Set(20 << 10)
		second("lowered", 20<<10)
		a.Set(0)
		before := total()
		time.Sleep(time.Second)
		if got := total() - before; got < 100<<20 {
			t.Errorf("without a limit: %d in a second", got)
		}
		a.Set(1 << 20)
		second("back on", 1<<20)
		stop()
		wg.Wait()
	})
}

// A load moved while the limit drops is not charged at the new one: 256 KB at
// 10 KB/s would stop the app for 25 seconds.
func TestLoweringTheLimitDoesNotStopTheApp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, before := range []int64{0, 100 << 20} {
			a := &Allowance{}
			a.Set(before)
			var first Turn
			n := a.Ask(&first)
			a.Set(10 << 10)
			a.Pay(&first, n)
			second := newMover(a)
			ctx, stop := context.WithTimeout(t.Context(), time.Second)
			second.run(ctx)
			stop()
			within(t, "the second after", second.moved.Load(), 10<<10, 45)
		}
	})
}

func TestClosingPassesTheTurnOn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &Allowance{}
		a.Set(1 << 20)
		var called []string
		turn := func(name string) *Turn { return &Turn{Call: func() { called = append(called, name) }} }
		holder, leaver, last := turn("holder"), turn("leaver"), turn("last")
		if a.Ask(holder) == 0 {
			t.Fatal("first connection was not let in")
		}
		if a.Ask(leaver) != 0 || a.Ask(last) != 0 {
			t.Fatal("two let in at once")
		}
		leaver.Leave()
		holder.Leave()
		if len(called) != 1 || called[0] != "last" {
			t.Fatalf("called %v", called)
		}
		if a.Ask(last) == 0 {
			t.Fatal("the called connection was not let in")
		}
		a.Pay(last, 1)
		(&Turn{}).Leave() // never asked
	})
}

func TestWaitStopsWithItsConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &Allowance{}
		a.Set(10 << 10)
		var first, second, third Turn
		ctx, stop := context.WithCancel(t.Context())
		if err := a.Wait(ctx, &first, 100<<10); err != nil { // ten seconds' worth
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- a.Wait(ctx, &second, 1) }()
		synctest.Wait()
		stop()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("Wait = %v", err)
		}
		start := time.Now()
		if err := a.Wait(t.Context(), &third, 1); err != nil {
			t.Fatal(err)
		}
		if waited := time.Since(start); waited < 9*time.Second || waited > 11*time.Second {
			t.Fatalf("the next waited %v", waited)
		}
	})
}

func TestNoLimit(t *testing.T) {
	var app *App
	for _, a := range []*Allowance{nil, app.Way(true), app.Way(false), (&App{}).Way(true)} {
		var turn Turn
		if n := a.Ask(&turn); n != Most {
			t.Errorf("Ask = %d", n)
		}
		a.Pay(&turn, Most)
		if err := a.Wait(t.Context(), &turn, 1<<30); err != nil {
			t.Error(err)
		}
		if a.Load() != Most || a.Window() != 0 || a.Queue() != 0 {
			t.Errorf("load %d, window %d, queue %d", a.Load(), a.Window(), a.Queue())
		}
	}
}

func TestBuffersFollowTheLimit(t *testing.T) {
	for _, tc := range []struct {
		rate          int64
		window, queue int
	}{{10 << 10, 16 << 10, 16 << 10}, {1 << 20, 157286, 209715}, {2 << 20, 314572, 419430}, {1 << 30, 16 << 20, 4 << 20}} {
		a := &Allowance{}
		a.Set(tc.rate)
		if a.Window() != tc.window || a.Queue() != tc.queue {
			t.Errorf("%d: window %d queue %d, want %d and %d", tc.rate, a.Window(), a.Queue(), tc.window, tc.queue)
		}
	}
}

// The app's downloads share the receive buffer. A connection that moves little
// takes none of the big one's part, or a far server would fill too little of
// the limit.
func TestDownloadsShareTheBuffer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &Allowance{}
		a.Set(4 << 20)
		whole := int64(a.Window())
		run := func(what string, want int64, movers ...*mover) {
			t.Helper()
			ctx, stop := context.WithCancel(t.Context())
			var wg sync.WaitGroup
			for _, m := range movers {
				wg.Go(func() { m.run(ctx) })
			}
			time.Sleep(2500 * time.Millisecond)
			within(t, what, int64(a.Window()), want, 10)
			stop()
			wg.Wait()
		}
		movers := make([]*mover, 8)
		for i := range movers {
			movers[i] = newMover(a)
		}
		run("one", whole, movers[0])
		run("eight", whole/8, movers...)
		for _, m := range movers[1:] {
			m.share = 1
		}
		run("one big and seven small", whole, movers...)
	})
}

// Every kind of call at once, for the race detector, and nobody is forgotten.
func TestManyConnectionsComeAndGo(t *testing.T) {
	a := &Allowance{}
	a.Set(50 << 20)
	ctx, stop := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer stop()
	var wg sync.WaitGroup
	var moved atomic.Int64
	for i := range 32 {
		wg.Go(func() {
			for ctx.Err() == nil {
				life, end := context.WithTimeout(ctx, time.Duration(1+i)*time.Millisecond)
				if i%4 == 0 {
					var turn Turn
					// Without a limit Wait never looks at its context.
					for life.Err() == nil && a.Wait(life, &turn, 1400) == nil {
						moved.Add(1400)
					}
				} else {
					m := newMover(a)
					m.run(life)
					moved.Add(m.moved.Load())
				}
				end()
			}
		})
	}
	wg.Go(func() {
		for i := int64(1); ctx.Err() == nil; i++ {
			a.Set(i % 3 * 20 << 20)
			time.Sleep(3 * time.Millisecond)
		}
	})
	wg.Wait()
	if a.holder != nil || a.waiting.Len() != 0 {
		t.Errorf("left behind: holder %v, %d waiting", a.holder, a.waiting.Len())
	}
	if moved.Load() == 0 {
		t.Error("nothing moved")
	}
}
