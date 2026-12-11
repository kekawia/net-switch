//go:build windows

package main

import (
	"sync"
	"sync/atomic"
	"time"
)

// A slow line for the scoreboard. The owner's DSL lines on 2026-12-11 gave
// about 6 Mbit/s with a ~100 ms round trip, and through Net Switch only about
// half of that, on 1.0.0 too. TestISP is a local, effectively unlimited path,
// so CI never saw it. While shaping is on, packets toward the host leave one
// after another at the set rate through a FIFO of bufferBytes (tail drop, like
// a modem's queue), and each direction waits delay on top.
type shaper struct {
	mu       sync.Mutex
	rate     int64         // bits per second toward the host; 0 = shaping off
	delay    time.Duration // added in each direction
	buffer   int64         // bytes the queue toward the host may hold
	nextFree time.Time     // when the bottleneck finishes the last queued packet
	down     chan shaped
	up       chan shaped
	drops    atomic.Uint64
}

type shaped struct {
	data []byte
	at   time.Time
}

type shapeSettings struct {
	DownKbps    int64 `json:"downKbps"`
	DelayMs     int64 `json:"delayMs"`
	BufferBytes int64 `json:"bufferBytes"`
}

func (s *shaper) set(c shapeSettings) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rate, s.delay, s.buffer = c.DownKbps*1000, time.Duration(c.DelayMs)*time.Millisecond, c.BufferBytes
	if s.buffer <= 0 {
		s.buffer = 128 << 10
	}
}

func (s *shaper) on() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rate > 0
}

// start runs the two delivery loops; each keeps its packets in order.
func (s *shaper) start(done <-chan struct{}, toHost func([]byte), toGateway func([]byte)) {
	s.down, s.up = make(chan shaped, 65536), make(chan shaped, 65536)
	deliver := func(queue <-chan shaped, send func([]byte)) {
		for {
			select {
			case <-done:
				return
			case p := <-queue:
				if wait := time.Until(p.at); wait > 0 {
					select {
					case <-done:
						return
					case <-time.After(wait):
					}
				}
				send(p.data)
			}
		}
	}
	go deliver(s.down, toHost)
	go deliver(s.up, toGateway)
}

// toHost queues a copy of a packet for the host; false means it was dropped.
func (s *shaper) toHost(data []byte) bool {
	now := time.Now()
	s.mu.Lock()
	start := s.nextFree
	if start.Before(now) {
		start = now
	}
	if backlog := int64(start.Sub(now)) * s.rate / 8 / int64(time.Second); backlog+int64(len(data)) > s.buffer {
		s.mu.Unlock()
		s.drops.Add(1)
		return false
	}
	s.nextFree = start.Add(time.Duration(int64(len(data)) * 8 * int64(time.Second) / s.rate))
	at := s.nextFree.Add(s.delay)
	s.mu.Unlock()
	select {
	case s.down <- shaped{append([]byte(nil), data...), at}:
		return true
	default:
		s.drops.Add(1)
		return false
	}
}

// toGateway queues a copy of a host packet to reach the gateway after delay.
func (s *shaper) toGateway(data []byte) {
	s.mu.Lock()
	at := time.Now().Add(s.delay)
	s.mu.Unlock()
	select {
	case s.up <- shaped{append([]byte(nil), data...), at}:
	default:
		s.drops.Add(1)
	}
}
