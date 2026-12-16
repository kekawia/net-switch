// Package limit holds an app to the download and upload speed chosen for it.
//
// An app has one allowance per direction, shared by all its connections on
// every line. A connection asks before it moves bytes. Under the limit, with
// nobody waiting, it moves one load and pays for it; otherwise it joins the
// queue and is called when its turn comes. Turns go round, so one busy
// connection cannot starve the app's others, and a load wakes one connection,
// not all of them.
package limit

import (
	"container/list"
	"context"
	"sync"
	"time"
)

const (
	// Most is what one turn moves at most, and all a turn moves without a limit.
	Most = 256 << 10
	// least keeps a turn worth its wakeup at very low limits.
	least = 2 << 10
	// turnsPerSecond sets a load's size: the limit's share of this many turns.
	turnsPerSecond = 200
	// saved bounds what a quiet app saves up, so it never starts with a burst.
	// It is above the 16 ms steps Windows' clock can take.
	saved = 25 * time.Millisecond
	// MaxWait is how long a datagram may wait for its turn. Past that the app
	// is told by a loss, as by any full line.
	MaxWait = 200 * time.Millisecond
)

// App is one app's two allowances. nil and the zero value limit nothing.
type App struct{ down, up Allowance }

// Way is the app's allowance for uploads or downloads.
func (a *App) Way(up bool) *Allowance {
	switch {
	case a == nil:
		return nil
	case up:
		return &a.up
	default:
		return &a.down
	}
}

// Allowance is one app's limit in one direction. nil and the zero value limit
// nothing. It stays the same object when the limit changes, so connections
// that are already open follow.
type Allowance struct {
	mu      sync.Mutex
	rate    int64     // bytes per second; 0 is no limit
	next    time.Time // when the app may move its next load
	holder  *Turn     // let in, and not yet paid
	waiting list.List // of *Turn
	timer   *time.Timer

	// What moved in the second under way, by all and by the busiest
	// connection, and the busiest one's part of the second before; 0 is unknown.
	second         uint64
	began          time.Time
	moved, busiest int64
	part           float64
}

// Turn is one connection's place in one allowance. Call runs when its turn
// comes, or when the limit is gone; it must not block or use the allowance.
// Only its connection may use a Turn, one call at a time.
type Turn struct {
	Call   func()
	in     *Allowance
	place  *list.Element // in.mu
	called chan struct{} // Wait only
	second uint64        // in.mu; moved is what it moved in that second of in
	moved  int64
}

// Set changes the limit, in bytes per second; 0 removes it. A turn under way
// is free: it moves a load of the old size, which a much lower limit would
// take minutes to pay for.
func (a *Allowance) Set(rate int64) {
	a.mu.Lock()
	if rate == a.rate {
		a.mu.Unlock()
		return
	}
	a.rate, a.next, a.holder = rate, time.Now(), nil
	var calls []*Turn
	if rate == 0 {
		for a.waiting.Len() != 0 {
			calls = append(calls, a.takeLocked(a.waiting.Front()))
		}
	} else if t := a.passLocked(); t != nil {
		calls = append(calls, t)
	}
	a.mu.Unlock()
	for _, t := range calls {
		t.Call()
	}
}

// Ask returns how many bytes t may move now. Having moved them, or fewer, or
// none, t must Pay. 0 means it is not t's turn: t waits and will be called.
func (a *Allowance) Ask(t *Turn) int {
	if a == nil {
		return Most
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.rate == 0 {
		return Most
	}
	t.in = a
	if a.holder == nil && a.waiting.Len() == 0 && !a.next.After(time.Now()) {
		a.holder = t
	}
	if a.holder == t {
		return a.loadLocked()
	}
	if t.place == nil {
		t.place = a.waiting.PushBack(t)
		// With nobody in, only the clock moves the queue on.
		if a.holder == nil {
			a.waitLocked()
		}
	}
	return 0
}

// Pay ends t's turn with the bytes it moved, and calls the next in the queue.
func (a *Allowance) Pay(t *Turn, moved int) {
	if a == nil {
		return
	}
	a.mu.Lock()
	if a.holder != t {
		a.mu.Unlock()
		return
	}
	a.holder = nil
	now := time.Now()
	if oldest := now.Add(-saved); a.next.Before(oldest) {
		a.next = oldest
	}
	a.next = a.next.Add(time.Duration(float64(moved) / float64(a.rate) * float64(time.Second)))
	a.countLocked(t, int64(moved), now)
	next := a.passLocked()
	a.mu.Unlock()
	if next != nil {
		next.Call()
	}
}

// countLocked keeps the busiest connection's part of what the app moves. Eight
// equal downloads make it an eighth; one download beside a few connections
// that move little leaves it near the whole.
func (a *Allowance) countLocked(t *Turn, moved int64, now time.Time) {
	if now.Sub(a.began) >= time.Second {
		if a.moved != 0 {
			a.part = float64(a.busiest) / float64(a.moved)
		}
		a.second++
		a.began, a.moved, a.busiest = now, 0, 0
	}
	if t.second != a.second {
		t.second, t.moved = a.second, 0
	}
	t.moved += moved
	a.moved += moved
	a.busiest = max(a.busiest, t.moved)
}

// Leave gives up t's place or turn, when its connection closes.
func (t *Turn) Leave() {
	a := t.in
	if a == nil {
		return
	}
	a.mu.Lock()
	if t.place != nil {
		a.takeLocked(t.place)
	}
	if a.holder == t {
		a.holder = nil
	}
	next := a.passLocked()
	a.mu.Unlock()
	if next != nil {
		next.Call()
	}
}

// Wait is for a connection that already holds the bytes, on a goroutine of its
// own: it returns once they may go on, paid for. It sets t's Call.
func (a *Allowance) Wait(ctx context.Context, t *Turn, bytes int) error {
	if a == nil {
		return nil
	}
	if t.called == nil {
		t.called = make(chan struct{}, 1)
		t.Call = func() {
			select {
			case t.called <- struct{}{}:
			default:
			}
		}
	}
	for a.Ask(t) == 0 {
		select {
		case <-t.called:
		case <-ctx.Done():
			t.Leave()
			return ctx.Err()
		}
	}
	a.Pay(t, bytes)
	return nil
}

// Load is what one turn moves.
func (a *Allowance) Load() int {
	if a == nil {
		return Most
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.rate == 0 {
		return Most
	}
	return a.loadLocked()
}

// Window is the receive buffer of each of a limited app's TCP connections, 0
// without a limit. What it takes in arrives at the line's full speed, before
// the sender can feel the limit, so together they hold 150 ms of the limit:
// small, and still enough for one connection to a server 150 ms away to reach
// the whole limit. The app's downloads share it, or eight small bursts would
// add up to a big one. 16 MB is the most a TCP window can offer on Windows.
func (a *Allowance) Window() int {
	if a == nil {
		return 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	part := a.part
	if part == 0 {
		part = 1
	}
	return min(16<<20, a.worthLocked(150*time.Millisecond, part))
}

// Queue is the receive buffer of a limited app's UDP socket, which holds the
// datagrams waiting for their turn; 0 without a limit.
func (a *Allowance) Queue() int {
	if a == nil {
		return 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return min(4<<20, a.worthLocked(MaxWait, 1))
}

// worthLocked is part of d's worth of the limit, at least 16 KB; 0 without one.
func (a *Allowance) worthLocked(d time.Duration, part float64) int {
	if a.rate == 0 {
		return 0
	}
	return max(16<<10, int(float64(a.rate)*d.Seconds()*part))
}

func (a *Allowance) loadLocked() int {
	return int(min(Most, max(least, a.rate/turnsPerSecond)))
}

// takeLocked removes one place from the queue.
func (a *Allowance) takeLocked(e *list.Element) *Turn {
	t := a.waiting.Remove(e).(*Turn)
	t.place = nil
	return t
}

// passLocked lets the next in the queue in, for the caller to call after it
// lets go of mu, or sets the clock for when that is due.
func (a *Allowance) passLocked() *Turn {
	if a.holder != nil || a.waiting.Len() == 0 {
		return nil
	}
	if a.next.After(time.Now()) {
		a.waitLocked()
		return nil
	}
	a.holder = a.takeLocked(a.waiting.Front())
	return a.holder
}

func (a *Allowance) waitLocked() {
	wait := max(0, time.Until(a.next))
	if a.timer != nil {
		a.timer.Reset(wait)
		return
	}
	a.timer = time.AfterFunc(wait, func() {
		a.mu.Lock()
		next := a.passLocked()
		a.mu.Unlock()
		if next != nil {
			next.Call()
		}
	})
}
