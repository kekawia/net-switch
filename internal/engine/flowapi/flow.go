// Package flowapi is the shared boundary between packet forwarding and control.
package flowapi

import (
	"context"
	"net/netip"
	"time"

	"github.com/kekawia/net-switch/internal/engine/limit"
	"github.com/kekawia/net-switch/internal/engine/platform"
)

type Decision struct {
	Lane     string `json:"lane"`
	Line     string `json:"line"`
	Revision uint64 `json:"revision"`
	// Place is true when an app place rule chose Lane rather than the app's
	// own line or sharing. Omitted when false so wire payloads without places
	// stay unchanged.
	Place bool `json:"place,omitempty"`
}

// Begin reserves global capacity before lookup, goroutines or buffers. Resolve
// performs per-owner admission and the policy decision as one transaction.
type Controller interface {
	Begin(string, platform.Tuple) (Ticket, error)
	AllowReject(string) bool
	ReservePending(int) bool
	ReleasePending(int)
	ReserveReply(int) bool
	ReleaseReply(int)
}

// TupleRejectController extends Controller with tuple-aware TCP rejection
// pacing so silently dropped SYN tuples awaiting retransmit are not starved
// behind newer bursts when the per-second notice cap resets.
type TupleRejectController interface {
	AllowRejectTuple(app string, tuple platform.Tuple) bool
}

// SetupObserver extends Controller with how long each successful outbound TCP
// dial took on its line, the evidence Auto balancing uses to see a full queue.
type SetupObserver interface {
	LineConnected(line string, destination netip.Addr, took time.Duration)
}

// LineErrorObserver extends Controller with the failures that may be the line's:
// which app's connection failed on it, and how.
type LineErrorObserver interface {
	LineError(line, app string, err error)
}

type Ticket interface {
	Resolve(platform.Owner) (Decision, error)
	Buffers() (receive, send int)
	Established(netip.Addr)
	Add(up, down uint64)
	SetCancel(context.CancelFunc)
	// TimeWait releases live-flow capacity and reserves a retained endpoint
	// (TIME_WAIT or payload-free LAST_ACK/CLOSING). Repeated calls are safe.
	// False skips TIME_WAIT. Closing reserves the same slot for a FIN-only
	// endpoint, or counts overflow while it waits for its final ACK. Overflow
	// must get a grace period before a reset. EndTimeWait releases either.
	TimeWait() bool
	Closing() bool
	EndTimeWait()
	// Retire releases live-flow capacity while preserving final accounting.
	Retire()
	Close()
}

// NamedTicket is a Ticket whose policy can send some of an app's connections
// to another line by the site name the app sends first (package sniff).
type NamedTicket interface {
	// WantsName reports whether the owner's app has places matched by site
	// name. Only then does the forwarder read the first message before
	// ResolveNamed; every other flow resolves exactly as before.
	WantsName(platform.Owner) bool
	// ResolveNamed is Resolve given that name, "" when none was read.
	ResolveNamed(platform.Owner, string) (Decision, error)
}

// LimitedTicket is a Ticket whose policy can hold the app to a speed.
type LimitedTicket interface {
	// Limit is the app's allowances, nil while it never had a limit. Relays
	// ask on every turn, so a limit set during a download takes hold at once;
	// once there, the allowances stay the same for the ticket's life.
	Limit() *limit.App
}

// LimitOf is the allowances of the ticket's app, nil while it has none.
func LimitOf(t Ticket) *limit.App {
	if limited, ok := t.(LimitedTicket); ok {
		return limited.Limit()
	}
	return nil
}

type Output interface{ Send([]byte) bool }

// DatagramOutput takes ownership of a complete datagram's packets. The batch
// is accepted atomically or dropped. release runs exactly once after every
// packet has been written or discarded, including rejection and shutdown.
// It may run before SendBatch returns and must not call back into the output.
type DatagramOutput interface {
	Output
	SendBatch(packets [][]byte, release func()) bool
}

const UDPReadBuffer = 64 << 10
const UDPReplyBudget = 8 << 20

// Adapter scratch space, one queued ICMP quotation, and its bounded MTU cache
// are accounted per socket. Receive buffers are borrowed only when readable
// and charged to the separate established-reply budget during the borrow.
const UDPAdapterBuffer = 8 << 10

type Event struct {
	Type    string `json:"event"`
	Message string `json:"message"`
	App     string `json:"app,omitempty"`
	Line    string `json:"line,omitempty"`
}
