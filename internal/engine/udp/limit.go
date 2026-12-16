package udp

import (
	"github.com/kekawia/net-switch/internal/engine/flowapi"
	"github.com/kekawia/net-switch/internal/engine/limit"
	"github.com/kekawia/net-switch/internal/engine/platform"
)

// Under an app's limit its replies wait in the OS socket and its own datagrams
// in the session's queue. Both hold about limit.MaxWait, so the app soon sees
// a loss and slows down, as on a line of that speed.

// limitedPending bounds one session's queue under the highest limits, so a
// few sessions cannot use up the engine's whole budget for waiting datagrams.
const limitedPending = 1 << 20

// room is how many datagrams and bytes the session's queue takes. Under a
// limit it grows to what the app may send in limit.MaxWait, each datagram
// being kept twice: a fast app fills the usual queue between two turns, and
// takes the losses for a line slower than its limit.
func (s *session) room() (packets, bytes int) {
	waits := 2 * flowapi.LimitOf(s.ticket).Way(true).Queue()
	bytes = min(limitedPending, max(PendingBytes, waits))
	return PendingPackets * bytes / PendingBytes, bytes
}

// next takes the next datagram to send, held being one already taken, with the
// session's owner and whether that is still certain. One that waited too long
// for its turn gives way to the newer ones behind it.
func (s *session) next(held *datagram) (d *datagram, owner platform.Owner, fresh bool) {
	n := s.n
	s.mu.Lock()
	defer s.mu.Unlock()
	d = held
	for len(s.queue) != 0 && (d == nil || !d.arrived.IsZero() && n.now().Sub(d.arrived) > limit.MaxWait) {
		if d != nil {
			n.Dropped.Add(1)
			n.control.ReleasePending(d.bytes)
		}
		first := s.queue[0]
		s.queue[0] = datagram{}
		s.queue = s.queue[1:]
		s.bytes -= first.bytes
		d = &first
	}
	return d, s.owner, !s.closed && n.now().Sub(s.validated) < IdentityMaxAge
}

// holdReplies sizes the OS socket's buffer for the replies waiting under a
// limit; 0 is the system's own size. Only the session's reader calls it.
func (s *session) holdReplies(bytes int) {
	if bytes == s.holds {
		return
	}
	s.holds = bytes
	if socket, ok := s.socket.(platform.ReceiveSizer); ok {
		// A refusal leaves the size as it was: the limit holds all the same.
		_ = socket.SetReceiveBuffer(bytes)
	}
}
