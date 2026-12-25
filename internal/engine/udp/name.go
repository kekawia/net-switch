package udp

import (
	"context"
	"encoding/binary"
	"net/netip"
	"time"

	"github.com/kekawia/net-switch/internal/engine/flowapi"
	"github.com/kekawia/net-switch/internal/engine/platform"
	"github.com/kekawia/net-switch/internal/engine/sniff"
)

// resolve chooses the session's line. An app with places matched by site name
// may be opening a QUIC connection, which names its site in its first Initial
// packets: those are read, up to sniff.MaxQUICDatagrams datagrams or
// sniff.FirstMessageWait, before the line is chosen. Anything that is not a
// QUIC Initial is decided on its first datagram, as for every other app.
func (s *session) resolve(ctx context.Context, owner platform.Owner) (flowapi.Decision, error) {
	named, ok := s.ticket.(flowapi.NamedTicket)
	if !ok || !named.WantsName(owner) {
		return s.ticket.Resolve(owner)
	}
	name := s.quicName(ctx)
	// The wait took wake-ups meant for the send loop; the queue is not empty.
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return named.ResolveNamed(owner, name)
}

// ofTunnel reports whether the session is a WireGuard tunnel's own, to its
// server. The system is only asked about what WireGuard could have sent: a type
// from 1 to 4, three zero bytes, and the size that goes with the type.
// https://github.com/WireGuard/wireguard-go/blob/master/device/noise-protocol.go
func (s *session) ofTunnel() bool {
	tunnels, ok := s.n.owners.(platform.TunnelLookup)
	if !ok {
		return false
	}
	s.mu.Lock()
	var first datagram
	if len(s.queue) > 0 {
		first = s.queue[0]
	}
	s.mu.Unlock()
	size := len(first.payload)
	if size < 32 {
		return false
	}
	kind := binary.LittleEndian.Uint32(first.payload)
	fits := kind == 1 && size == 148 || kind == 2 && size == 92 || kind == 3 && size == 64 || kind == 4
	return fits && tunnels.TunnelServer(first.destination)
}

// quicName reads the queued datagrams to the session's first destination as
// QUIC Initials. They stay queued: the line chosen sends them all.
func (s *session) quicName(ctx context.Context) string {
	var reader sniff.QUIC
	timer := time.NewTimer(sniff.FirstMessageWait)
	defer timer.Stop()
	var to netip.AddrPort
	read := 0
	for {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return ""
		}
		// Payloads are never changed once queued, and only this goroutine
		// takes datagrams off the queue before the line is chosen.
		var payloads [][]byte
		for ; read < len(s.queue); read++ {
			d := s.queue[read]
			if !to.IsValid() {
				to = d.destination
			}
			if d.destination == to {
				payloads = append(payloads, d.payload)
			}
		}
		s.mu.Unlock()
		for _, p := range payloads {
			if name, status := reader.Add(p); status != sniff.More {
				return name
			}
		}
		select {
		case <-ctx.Done():
			return ""
		case <-s.done:
			return ""
		case <-timer.C:
			return ""
		case <-s.wake:
		}
	}
}
