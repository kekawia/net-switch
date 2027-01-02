// Package flows owns admission reservations and cumulative accounting. The
// same lock makes revision apply points and flow admission totally ordered.
package flows

import (
	"context"
	"errors"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kekawia/net-switch/internal/engine/flowapi"
	"github.com/kekawia/net-switch/internal/engine/limit"
	"github.com/kekawia/net-switch/internal/engine/platform"
	"github.com/kekawia/net-switch/internal/engine/policy"
	"github.com/kekawia/net-switch/internal/engine/proxy"
)

var ErrBudget = errors.New("routing capacity exhausted")
var ErrStopped = errors.New("routing is not running")
var ErrStale = errors.New("stale revision")
var ErrConflict = errors.New("revision conflict")

type StateStore interface{ SaveApplied(policy.Applied) error }
type Record struct {
	ID             uint64         `json:"id"`
	Epoch          uint64         `json:"epoch"`
	Start          time.Time      `json:"start"`
	Point          uint64         `json:"point"`
	Owner          platform.Owner `json:"app"`
	Protocol       string         `json:"protocol"`
	Source         netip.AddrPort `json:"source"`
	Destination    netip.AddrPort `json:"destination"`
	PhysicalSource netip.Addr     `json:"physicalSource"`
	Name           string         `json:"name,omitempty"`
	flowapi.Decision
	Up      uint64 `json:"up"`
	Down    uint64 `json:"down"`
	Closing bool   `json:"closing"`
	// Handshake: TCP, admitted, the app-side handshake not yet established.
	Handshake bool `json:"handshake,omitempty"`
	// Unresolved: admitted while its owner lookup still runs, so it has no
	// owner or decision yet. Only a full listing (PageAll) includes these.
	Unresolved bool `json:"unresolved,omitempty"`
}
type Bytes struct {
	Up   uint64 `json:"up"`
	Down uint64 `json:"down"`
}
type Totals struct {
	Apps  map[string]Bytes `json:"apps"`
	Lines map[string]Bytes `json:"lines"`
}
type Gauges struct {
	AccountingApps, AccountingLines                               int
	RefusedTCP, RefusedUDP                                        Refusals
	PeakUnknown, PeakUnknownUDP                                   int
	AdmittedUnknown, AdmittedUnknownUDP                           uint64
	PeakFlows, PeakHandshakes, PeakUDP, PeakPerApp, PeakUDPPerApp int
	PendingPeakBytes                                              int64
	// Non-cumulative buckets: 100 us wide through 20 ms, then overflow.
	// Histograms can be subtracted across a cold-socket test phase.
	LookupHistogram                                                                                   [201]uint64
	UDPReadBytes                                                                                      int64
	UDPReplyBytes, UDPReplyPeakBytes                                                                  int64
	UDPAdapterBytes                                                                                   int64
	DoubleReleases                                                                                    uint64
	TimeWait                                                                                          int
	TimeWaitSkipped                                                                                   uint64
	ClosingOverflow, ClosingOverflowPeak                                                              int
	EventsDropped                                                                                     uint64
	Flows, Handshakes, UDP, Unknown, UnknownUDP                                                       int
	TCPBytes, PendingBytes, SnapshotBytes, TotalsSnapshotBytes                                        int64
	Rejected, DroppedNotices, Admitted, LookupCount, LookupMisses, LookupAmbiguous, LookupNanoseconds uint64
	UnsupportedUDP                                                                                    uint64
}

type UnsupportedUDPSummary struct {
	Total uint64            `json:"total"`
	Lines map[string]uint64 `json:"lines,omitempty"`
	Apps  map[string]uint64 `json:"apps,omitempty"`
}

const (
	maxUnsupportedLines = 256
	maxUnsupportedApps  = 1024
)
const (
	rejectPerAppPerSec    = 1000
	rejectGlobalPerSec    = 5000
	rejectReservePerApp   = 500
	rejectReserveGlobal   = 2500
	rejectRetransmitGrace = 1500 * time.Millisecond
)

type waitingReject struct {
	app        string
	droppedSec int64
	expiresAt  time.Time
}

type counts struct{ flows, udp int }
type Table struct {
	applyMu                sync.Mutex
	mu                     sync.Mutex
	limits                 Limits
	now                    func() time.Time
	store                  StateStore
	policy                 *policy.Policy
	applied                *policy.Applied
	epoch, nextID, point   uint64
	k                      atomic.Uint64
	appTurns               map[string]uint64 // see appTurnLocked
	named                  atomic.Bool       // the policy has a place matched by site name
	flows                  map[uint64]*ticket
	apps                   map[string]counts
	appLimits              map[string]*limit.App // every app limited since the start; changed under applyMu and mu
	lineRefs               map[string]int        // resolved admissions; native socket pins cover closing tails
	balancer               *autoBalancer
	totals                 Totals
	accountingIDs          map[accountIdentity]uint64
	nextAccounting         uint64
	gauges                 Gauges
	snapshots              map[uint64]*snapshot
	totalSnapshots         map[uint64]*totalsSnapshot
	nextSnapshot           uint64
	rejectSecond           int64
	timeWaitLogSecond      int64
	rejectTotal            int
	rejectApps             map[string]int
	rejectWaiting          map[platform.Tuple]waitingReject
	rejectWaitingApps      map[string]int
	rejectPriorGlobal      int
	rejectPriorApps        map[string]int
	rejectWaitingNextSweep time.Time
	unsupportedLines       map[string]uint64
	unsupportedApps        map[string]uint64
	events                 chan flowapi.Event
	eventsDropped          atomic.Uint64
	pendingBytes           atomic.Int64
	udpReadBytes           atomic.Int64
	replyBytes             atomic.Int64
	replyPeakBytes         atomic.Int64
	pendingPeakBytes       atomic.Int64
	doubleReleases         atomic.Uint64
}

func New(l Limits, store StateStore) *Table {
	return &Table{
		limits:            l,
		now:               time.Now,
		store:             store,
		flows:             map[uint64]*ticket{},
		apps:              map[string]counts{},
		appTurns:          map[string]uint64{},
		appLimits:         map[string]*limit.App{},
		balancer:          newAutoBalancer(),
		totals:            Totals{Apps: map[string]Bytes{}, Lines: map[string]Bytes{}},
		snapshots:         map[uint64]*snapshot{},
		rejectApps:        map[string]int{},
		rejectWaiting:     map[platform.Tuple]waitingReject{},
		rejectWaitingApps: map[string]int{},
		rejectPriorApps:   map[string]int{},
		unsupportedLines:  map[string]uint64{},
		unsupportedApps:   map[string]uint64{},
		events:            make(chan flowapi.Event, 64),
	}
}
func (t *Table) SetEpoch(epoch uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if epoch != t.epoch {
		// A fenced controller cannot finish or acknowledge these snapshots.
		// Retained counters survive; the new controller reads them afresh.
		for id := range t.totalSnapshots {
			t.dropTotalsSnapshot(id)
		}
		clear(t.rejectWaiting)
		clear(t.rejectWaitingApps)
		t.rejectPriorGlobal = 0
		clear(t.rejectPriorApps)
		t.rejectWaitingNextSweep = time.Time{}
	}
	t.epoch = epoch
}
func (t *Table) Applied() *policy.Applied {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.applied == nil {
		return nil
	}
	a := *t.applied
	return &a
}
func (t *Table) Apply(r policy.Revision) (policy.Applied, error) {
	p, err := policy.Compile(r)
	if err != nil {
		return policy.Applied{}, err
	}
	t.applyMu.Lock()
	defer t.applyMu.Unlock()
	t.mu.Lock()
	if t.applied != nil {
		if r.N < t.applied.N {
			t.mu.Unlock()
			return policy.Applied{}, ErrStale
		}
		if r.N == t.applied.N {
			if r.Hash != t.applied.Hash {
				t.mu.Unlock()
				return policy.Applied{}, ErrConflict
			}
			a := *t.applied
			t.mu.Unlock()
			return a, nil
		}
	}
	t.mu.Unlock()
	// Only revision history is durable. The apply point belongs to this live
	// instance and is assigned after persistence, alongside the policy swap.
	a := policy.Applied{N: r.N, Hash: r.Hash}
	if t.store != nil {
		if err := t.store.SaveApplied(a); err != nil {
			return policy.Applied{}, err
		}
	}
	t.mu.Lock()
	t.point++
	a.Point = t.point
	t.policy = p
	t.named.Store(p.Named())
	t.applied = &a
	t.balancer.syncPolicy(p, t.now())
	t.addLimitsLocked(p.AppLimits())
	t.mu.Unlock()
	t.setLimits(p.AppLimits())
	return a, nil
}
func (t *Table) Unload() {
	t.applyMu.Lock()
	defer t.applyMu.Unlock()
	t.mu.Lock()
	t.policy = nil
	t.named.Store(false)
	t.applied = nil
	clear(t.appTurns)
	t.balancer.reset()
	t.mu.Unlock()
	t.setLimits(nil)
}
func (t *Table) Predict(app string) (policy.Prediction, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.policy == nil {
		return policy.Prediction{}, ErrStopped
	}
	return t.policy.Predict(app), nil
}

func (t *Table) EchoLine(ipv6 bool) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.policy == nil {
		return "", ErrStopped
	}
	d, err := t.policy.Decide(platform.Owner{}, 0, ipv6, 0)
	return d.Line, err
}

func (t *Table) Begin(protocol string, tuple platform.Tuple) (flowapi.Ticket, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.policy == nil {
		return nil, ErrStopped
	}
	if protocol != "tcp" && protocol != "udp" {
		return nil, errors.New("unknown transport")
	}
	if !tuple.Source.IsValid() || !tuple.Destination.IsValid() {
		return nil, errors.New("invalid tuple")
	}
	// The routed leg determines policy. A test-proxy client may reach us on
	// IPv4 loopback while asking for IPv6 (or the reverse).
	if tuple.Destination.Addr().Is6() && !t.policy.IPv6() && !(protocol == "udp" && t.policy.HasVPN()) {
		t.refusal(protocol).Policy++
		return nil, policy.ErrIPv6
	}
	if t.gauges.Flows >= t.limits.Flows || (protocol == "udp" && t.gauges.UDP >= t.limits.UDP) || (protocol == "tcp" && t.gauges.Handshakes >= t.limits.Handshakes) {
		t.refuseBegin(protocol)
		return nil, ErrBudget
	}
	t.nextID++
	f := &ticket{table: t, record: liveRecord{ID: t.nextID, Epoch: t.epoch, Start: t.now().UnixNano(), Protocol: protocol, Source: tuple.Source, Destination: tuple.Destination}}
	t.gauges.Flows++
	t.gauges.PeakFlows = max(t.gauges.PeakFlows, t.gauges.Flows)
	if protocol == "udp" {
		t.gauges.UDP++
		t.gauges.PeakUDP = max(t.gauges.PeakUDP, t.gauges.UDP)
		t.gauges.UDPAdapterBytes += flowapi.UDPAdapterBuffer
	} else {
		f.handshake = true
		f.receive, f.send = 64<<10, 64<<10
		t.gauges.Handshakes++
		t.gauges.PeakHandshakes = max(t.gauges.PeakHandshakes, t.gauges.Handshakes)
	}
	t.flows[f.record.ID] = f
	return f, nil
}

type ticket struct {
	accountMu                                          sync.RWMutex
	up, down                                           atomic.Uint64
	limit                                              atomic.Pointer[limit.App]
	lineLoad                                           *lineLoad
	lineAddresses                                      []netip.Addr
	table                                              *Table
	record                                             liveRecord
	tcpBytes                                           int64
	receive, send                                      int
	cancel                                             context.CancelFunc
	accountClosed, retired, timeWait, timeWaitReserved bool
	closingOverflow, resolved, closed, handshake       bool
	fromInternet                                       bool // what it brings shows that its line works
	setupRefused, countedHandshake                     bool
}

// Wire snapshots carry counters and a time.Time, but live tickets already
// own atomic counters and need only the start timestamp. Keep that duplication
// out of all 65,536 live objects; materialize it only during pagination.
type liveRecord struct {
	ID, Epoch, Point    uint64
	Start               int64
	Owner               platform.Owner
	Protocol            string
	Source, Destination netip.AddrPort
	PhysicalSource      netip.Addr
	Name                string
	flowapi.Decision
	Closing bool
}

func (f *ticket) snapshotRecord() Record {
	r := f.record
	return Record{ID: r.ID, Epoch: r.Epoch, Point: r.Point, Start: time.Unix(0, r.Start), Owner: r.Owner, Protocol: r.Protocol, Source: r.Source, Destination: r.Destination, PhysicalSource: r.PhysicalSource, Name: r.Name, Decision: r.Decision, Up: f.up.Load(), Down: f.down.Load(), Closing: r.Closing, Handshake: f.handshake, Unresolved: !f.resolved}
}

func (f *ticket) Resolve(owner platform.Owner) (flowapi.Decision, error) {
	return f.ResolveNamed(owner, "")
}

// WantsName reports whether the owner's app has places matched by site name,
// so the forwarder reads the connection's first message before it resolves.
// With no such place anywhere it costs one atomic load.
func (f *ticket) WantsName(owner platform.Owner) bool {
	t := f.table
	if !t.named.Load() {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.policy != nil && t.policy.WantsName(owner)
}

// maxAppTurns bounds the apps with a turn of their own. Later ones, and
// connections with no known app, share the common counter k.
const maxAppTurns = 4096

// appTurnLocked returns whose turn it is for an app's next Shared connection
// under fixed shares. Each app has its own turns, so another app's connections
// never take one of its lines away, and starts at its own place in their
// order, so apps with one connection don't all use the same line.
func (t *Table) appTurnLocked(app string) (uint64, bool) {
	if app == "" {
		return 0, false
	}
	if turn, ok := t.appTurns[app]; ok {
		return turn, true
	}
	if len(t.appTurns) >= maxAppTurns {
		return 0, false
	}
	return t.policy.FirstTurn(uint64(len(t.appTurns)) + 1), true
}

// ResolveNamed is Resolve with the site name the app sent first, "" when it
// sent none or it was not read.
func (f *ticket) ResolveNamed(owner platform.Owner, name string) (flowapi.Decision, error) {
	t := f.table
	t.mu.Lock()
	defer t.mu.Unlock()
	if f.closed || f.retired || f.record.Closing || t.policy == nil {
		return flowapi.Decision{}, ErrStopped
	}
	if f.resolved {
		return f.record.Decision, nil
	}
	if len(owner.Path) > 1024 || len(owner.AppID) > 512 || len(owner.Generation) > 256 {
		return flowapi.Decision{}, errors.New("owner identity too long")
	}
	to := policy.Destination{AddrPort: f.record.Destination, Name: name}
	turn, taken := uint64(0), false
	d, combined, err := t.policy.DecideWith(owner, f.record.Source.Port(), f.record.Destination.Addr().Is6(), to, t.k.Load()+1, func(k uint64) (string, bool) {
		if t.policy.AutoBalance() {
			chosen, ok := t.balancer.pickLocked(t.policy.ShareTargets(), k, t.now())
			return chosen.Lane, ok
		}
		turn, taken = t.appTurnLocked(owner.AppID)
		if !taken {
			return "", false
		}
		return t.policy.Turn(turn), true
	})
	if err != nil {
		t.refusal(f.record.Protocol).Policy++
		return flowapi.Decision{}, err
	}
	c := t.apps[owner.AppID]
	udp := f.record.Protocol == "udp"
	unknown := owner.AppID == ""
	if c.flows >= t.limits.PerApp || (udp && c.udp >= t.limits.UDPPerApp) || (unknown && (t.gauges.Unknown >= t.limits.Unknown || (udp && t.gauges.UnknownUDP >= t.limits.UnknownUDP))) {
		t.refuseOwner(f.record.Protocol, owner.AppID)
		return flowapi.Decision{}, ErrBudget
	}
	if !t.reserveAccounting(owner.AppID, d.Line) {
		t.refusal(f.record.Protocol).Accounting++
		return flowapi.Decision{}, ErrAccounting
	}
	c.flows++
	t.gauges.PeakPerApp = max(t.gauges.PeakPerApp, c.flows)
	if udp {
		c.udp++
		t.gauges.PeakUDPPerApp = max(t.gauges.PeakUDPPerApp, c.udp)
	}
	t.apps[owner.AppID] = c
	if unknown {
		t.gauges.Unknown++
		t.gauges.AdmittedUnknown++
		t.gauges.PeakUnknown = max(t.gauges.PeakUnknown, t.gauges.Unknown)
		if udp {
			t.gauges.UnknownUDP++
			t.gauges.AdmittedUnknownUDP++
			t.gauges.PeakUnknownUDP = max(t.gauges.PeakUnknownUDP, t.gauges.UnknownUDP)
		}
	}
	t.point++
	f.record.Point = t.point
	f.record.Name = name
	f.record.Decision = d
	f.record.Owner = owner
	t.attachLimitLocked(f)
	f.lineAddresses = t.policy.Addresses(d.Line)
	f.lineLoad = t.balancer.lineLocked(d.Line)
	f.fromInternet = fromInternet(f.record.Destination)
	if combined {
		t.balancer.noteAdmitLocked(d.Line, f.handshake)
		f.countedHandshake = f.handshake
		t.k.Add(1)
		if taken {
			t.appTurns[owner.AppID] = turn + 1
		}
	}
	f.resolved = true
	if t.lineRefs == nil {
		t.lineRefs = map[string]int{}
	}
	t.lineRefs[d.Line]++
	if !udp {
		t.clearRejectWaitingLocked(platform.Tuple{Source: f.record.Source, Destination: f.record.Destination})
	}
	t.gauges.Admitted++
	return d, nil
}
func (f *ticket) Buffers() (int, int) {
	t := f.table
	t.mu.Lock()
	defer t.mu.Unlock()
	return f.receive, f.send
}

func (f *ticket) Grow(receive, send int) bool {
	t := f.table
	t.mu.Lock()
	defer t.mu.Unlock()
	if f.closed || f.retired || !f.resolved || f.record.Protocol != "tcp" || receive < f.receive || send < f.send || receive > 8<<20 || send > 6<<20 {
		return false
	}
	delta := int64(receive-f.receive) + int64(send-f.send)
	if delta > t.limits.TCPBytes-t.gauges.TCPBytes {
		return false
	}
	t.gauges.TCPBytes += delta
	f.tcpBytes += delta
	f.receive, f.send = receive, send
	return true
}

// Shrink releases growth only after the relay has reduced both socket limits.
// The floor is count-admitted; only bytes above it consume the shared budget.
func (f *ticket) Shrink(receive, send int) {
	t := f.table
	t.mu.Lock()
	defer t.mu.Unlock()
	if f.closed || receive < MinTCP || send < MinTCP || receive > f.receive || send > f.send {
		return
	}
	delta := int64(f.receive-receive) + int64(f.send-send)
	f.receive, f.send = receive, send
	f.tcpBytes -= delta
	t.gauges.TCPBytes -= delta
}

// TimeWait exchanges live admission for a retained-endpoint slot. This includes
// payload-free LAST_ACK/CLOSING endpoints as well as TIME_WAIT. A transition
// between these states keeps the same reservation.
// False skips TIME_WAIT; it cannot reject a new flow.
func (f *ticket) TimeWait() bool {
	return f.retain(false)
}

// Closing counts FIN-only overflow until removal or entry into TIME_WAIT.
// The forwarder's sweep grants it one second for the FIN to be acknowledged.
func (f *ticket) Closing() bool {
	return f.retain(true)
}

func (f *ticket) retain(closing bool) bool {
	t := f.table
	t.mu.Lock()
	defer t.mu.Unlock()
	if !closing {
		f.endOverflowLocked()
	}
	if f.closed || f.timeWait {
		return f.timeWaitReserved
	}
	f.timeWait = true
	f.retireLocked()
	if t.gauges.TimeWait >= t.limits.TimeWait {
		t.gauges.TimeWaitSkipped++
		if closing {
			f.closingOverflow = true
			t.gauges.ClosingOverflow++
			t.gauges.ClosingOverflowPeak = max(t.gauges.ClosingOverflowPeak, t.gauges.ClosingOverflow)
		}
		second := t.now().Unix()
		if t.gauges.TimeWaitSkipped == 1 || second != t.timeWaitLogSecond {
			t.timeWaitLogSecond = second
			t.Emit(flowapi.Event{Type: "log", Message: "retained TCP endpoint cap reached; skipping TIME_WAIT, allowing FIN ACKs one second before reset", App: f.record.Owner.AppID})
		}
		return false
	}
	f.timeWaitReserved = true
	t.gauges.TimeWait++
	return true
}

// EndTimeWait releases the endpoint slot on removal, not on the next sweep.
func (f *ticket) EndTimeWait() {
	f.table.mu.Lock()
	defer f.table.mu.Unlock()
	f.endTimeWaitLocked()
}

func (f *ticket) endTimeWaitLocked() {
	f.endOverflowLocked()
	if f.timeWaitReserved {
		f.timeWaitReserved = false
		f.table.gauges.TimeWait--
	}
}

func (f *ticket) endOverflowLocked() {
	if f.closingOverflow {
		f.closingOverflow = false
		f.table.gauges.ClosingOverflow--
	}
}

// Retire frees admission immediately while the relay finishes its last byte
// accounting. Close folds those bytes and releases memory once the relay ends.
func (f *ticket) Retire() {
	f.table.mu.Lock()
	defer f.table.mu.Unlock()
	f.retireLocked()
}

func (f *ticket) retireLocked() {
	if f.retired {
		return
	}
	f.retired = true
	t := f.table
	t.gauges.Flows--
	if f.handshake {
		t.gauges.Handshakes--
		f.handshake = false
	}
	if f.countedHandshake {
		f.countedHandshake = false
		if f.lineLoad != nil && f.lineLoad.handshakes > 0 {
			f.lineLoad.handshakes--
		}
	}
	udp := f.record.Protocol == "udp"
	if udp {
		t.gauges.UDP--
		t.gauges.UDPAdapterBytes -= flowapi.UDPAdapterBuffer
	}
	if f.resolved {
		t.lineRefs[f.record.Line]--
		if t.lineRefs[f.record.Line] == 0 {
			delete(t.lineRefs, f.record.Line)
		}
		app := f.record.Owner.AppID
		c := t.apps[app]
		c.flows--
		if udp {
			c.udp--
		}
		if c.flows == 0 {
			delete(t.apps, app)
		} else {
			t.apps[app] = c
		}
		if app == "" {
			t.gauges.Unknown--
			if udp {
				t.gauges.UnknownUDP--
			}
		}
	}
}
func (f *ticket) Established(source netip.Addr) {
	t := f.table
	t.mu.Lock()
	defer t.mu.Unlock()
	if f.closed {
		return
	}
	f.record.PhysicalSource = source
	if f.handshake {
		t.gauges.Handshakes--
		f.handshake = false
	}
	if f.countedHandshake {
		f.countedHandshake = false
		if f.lineLoad != nil && f.lineLoad.handshakes > 0 {
			f.lineLoad.handshakes--
		}
	}
}
func (f *ticket) SetCancel(cancel context.CancelFunc) {
	t := f.table
	t.mu.Lock()
	f.cancel = cancel
	closing := f.closed || f.record.Closing
	t.mu.Unlock()
	if closing {
		cancel()
	}
}
func (f *ticket) Add(up, down uint64) {
	// The per-ticket gate makes close's final fold atomic with respect to a
	// concurrent UDP completion, without taking the packet-path table lock.
	f.accountMu.RLock()
	defer f.accountMu.RUnlock()
	if f.accountClosed {
		return
	}
	f.up.Add(up)
	f.down.Add(down)
	if f.lineLoad != nil {
		if total := up + down; total > 0 {
			f.lineLoad.totalBytes.Add(total)
		}
		if down > 0 && f.fromInternet {
			f.lineLoad.downBytes.Add(down)
		}
	}
}
func (f *ticket) Close() {
	t := f.table
	t.mu.Lock()
	defer t.mu.Unlock()
	if f.closed {
		return
	}
	f.closed = true
	if f.countedHandshake {
		f.countedHandshake = false
		if f.lineLoad != nil && f.lineLoad.handshakes > 0 {
			f.lineLoad.handshakes--
		}
	}
	f.endTimeWaitLocked()
	f.retireLocked()
	delete(t.flows, f.record.ID)
	t.gauges.TCPBytes -= f.tcpBytes
	if f.resolved {
		f.accountMu.Lock()
		f.accountClosed = true
		fold(t.totals.Apps, f.record.Owner.AppID, f.up.Load(), f.down.Load())
		fold(t.totals.Lines, f.record.Line, f.up.Load(), f.down.Load())
		f.accountMu.Unlock()
	}
}
func (t *Table) ReservePending(n int) bool {
	for {
		old := t.pendingBytes.Load()
		if n < 0 || int64(n) > t.limits.PendingBytes-old {
			return false
		}
		if t.pendingBytes.CompareAndSwap(old, old+int64(n)) {
			for peak := t.pendingPeakBytes.Load(); old+int64(n) > peak && !t.pendingPeakBytes.CompareAndSwap(peak, old+int64(n)); peak = t.pendingPeakBytes.Load() {
			}
			return true
		}
	}
}
func (t *Table) ReleasePending(n int) {
	for {
		old := t.pendingBytes.Load()
		if n < 0 || int64(n) > old {
			t.doubleReleases.Add(1)
			t.Emit(flowapi.Event{Type: "log", Message: "invalid pending byte release (possible double release)"})
			return
		}
		if t.pendingBytes.CompareAndSwap(old, old-int64(n)) {
			return
		}
	}
}

// Established replies cannot be starved by first-packet queues. This bound
// covers both borrowed receive storage and fragments retained by the writer.
func (t *Table) ReserveReply(n int) bool {
	for {
		old := t.replyBytes.Load()
		if n < 0 || int64(n) > flowapi.UDPReplyBudget-old {
			return false
		}
		if t.replyBytes.CompareAndSwap(old, old+int64(n)) {
			for peak := t.replyPeakBytes.Load(); old+int64(n) > peak && !t.replyPeakBytes.CompareAndSwap(peak, old+int64(n)); peak = t.replyPeakBytes.Load() {
			}
			return true
		}
	}
}
func (t *Table) ReleaseReply(n int) {
	for {
		old := t.replyBytes.Load()
		if n < 0 || int64(n) > old {
			t.doubleReleases.Add(1)
			t.Emit(flowapi.Event{Type: "log", Message: "invalid UDP reply byte release"})
			return
		}
		if t.replyBytes.CompareAndSwap(old, old-int64(n)) {
			return
		}
	}
}
func (t *Table) clearRejectWaitingLocked(tuple platform.Tuple) {
	_, _ = t.deleteRejectWaitingLocked(tuple)
}

func (t *Table) deleteRejectWaitingLocked(tuple platform.Tuple) (waitingReject, bool) {
	if len(t.rejectWaiting) == 0 {
		return waitingReject{}, false
	}
	w, ok := t.rejectWaiting[tuple]
	if !ok {
		return waitingReject{}, false
	}
	delete(t.rejectWaiting, tuple)
	if w.app != "" {
		if n := t.rejectWaitingApps[w.app] - 1; n <= 0 {
			delete(t.rejectWaitingApps, w.app)
		} else {
			t.rejectWaitingApps[w.app] = n
		}
	}
	if w.droppedSec < t.rejectSecond {
		t.rejectPriorGlobal--
		if w.app != "" {
			if n := t.rejectPriorApps[w.app] - 1; n <= 0 {
				delete(t.rejectPriorApps, w.app)
			} else {
				t.rejectPriorApps[w.app] = n
			}
		}
	}
	if len(t.rejectWaiting) == 0 {
		t.rejectWaitingNextSweep = time.Time{}
	}
	return w, true
}

func (t *Table) recordRejectWaitingLocked(tuple platform.Tuple, app string, droppedSec int64, expiresAt time.Time) {
	if len(t.rejectWaiting) >= rejectReserveGlobal || (app != "" && t.rejectWaitingApps[app] >= rejectReservePerApp) {
		return
	}
	t.rejectWaiting[tuple] = waitingReject{app: app, droppedSec: droppedSec, expiresAt: expiresAt}
	if app != "" {
		t.rejectWaitingApps[app]++
	}
	if droppedSec < t.rejectSecond {
		t.rejectPriorGlobal++
		if app != "" {
			t.rejectPriorApps[app]++
		}
	}
	if t.rejectWaitingNextSweep.IsZero() || expiresAt.Before(t.rejectWaitingNextSweep) {
		t.rejectWaitingNextSweep = expiresAt
	}
}

func (t *Table) sweepRejectWaitingLocked(now time.Time) {
	var earliest time.Time
	for tuple, w := range t.rejectWaiting {
		if !now.Before(w.expiresAt) {
			t.deleteRejectWaitingLocked(tuple)
			continue
		}
		if earliest.IsZero() || w.expiresAt.Before(earliest) {
			earliest = w.expiresAt
		}
	}
	if len(t.rejectWaiting) == 0 {
		t.rejectWaitingNextSweep = time.Time{}
		return
	}
	minNext := now.Add(10 * time.Millisecond)
	if earliest.Before(minNext) {
		earliest = minNext
	}
	t.rejectWaitingNextSweep = earliest
}

func (t *Table) rebuildRejectPriorLocked(now time.Time) {
	t.rejectPriorGlobal = 0
	clear(t.rejectPriorApps)
	var earliest time.Time
	for tuple, w := range t.rejectWaiting {
		if !now.Before(w.expiresAt) {
			delete(t.rejectWaiting, tuple)
			if w.app != "" {
				if n := t.rejectWaitingApps[w.app] - 1; n <= 0 {
					delete(t.rejectWaitingApps, w.app)
				} else {
					t.rejectWaitingApps[w.app] = n
				}
			}
			continue
		}
		if w.droppedSec < t.rejectSecond {
			t.rejectPriorGlobal++
			if w.app != "" {
				t.rejectPriorApps[w.app]++
			}
		}
		if earliest.IsZero() || w.expiresAt.Before(earliest) {
			earliest = w.expiresAt
		}
	}
	if len(t.rejectWaiting) == 0 {
		t.rejectWaitingNextSweep = time.Time{}
		return
	}
	minNext := now.Add(10 * time.Millisecond)
	if earliest.Before(minNext) {
		earliest = minNext
	}
	t.rejectWaitingNextSweep = earliest
}

func (t *Table) AllowReject(app string) bool {
	return t.AllowRejectTuple(app, platform.Tuple{})
}

func (t *Table) AllowRejectTuple(app string, tuple platform.Tuple) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	sec := now.Unix()
	if sec != t.rejectSecond {
		t.rejectSecond = sec
		t.rejectTotal = 0
		clear(t.rejectApps)
		t.rebuildRejectPriorLocked(now)
	} else if !t.rejectWaitingNextSweep.IsZero() && !now.Before(t.rejectWaitingNextSweep) {
		t.sweepRejectWaitingLocked(now)
	}

	recordApp := app
	if tuple != (platform.Tuple{}) {
		if w, ok := t.deleteRejectWaitingLocked(tuple); ok && now.Before(w.expiresAt) {
			if recordApp == "" {
				recordApp = w.app
			}
			if w.droppedSec < sec {
				if t.rejectTotal >= rejectGlobalPerSec || (app != "" && t.rejectApps[app] >= rejectPerAppPerSec) {
					t.recordRejectWaitingLocked(tuple, recordApp, sec, now.Add(rejectRetransmitGrace))
					t.gauges.DroppedNotices++
					return false
				}
				t.rejectTotal++
				if app != "" {
					t.rejectApps[app]++
				}
				t.Emit(flowapi.Event{Type: "log", Message: "flow rejected", App: app})
				return true
			}
		}
	}

	// Before attribution there is no app bucket: empty is not one shared
	// application. Otherwise five apps at 800/s are incorrectly throttled
	// together to 1,000/s when the total flow/session cap is reached.
	priorApp := 0
	if app != "" {
		priorApp = t.rejectPriorApps[app]
	}
	if t.rejectTotal+t.rejectPriorGlobal >= rejectGlobalPerSec || (app != "" && t.rejectApps[app]+priorApp >= rejectPerAppPerSec) {
		if tuple != (platform.Tuple{}) {
			t.recordRejectWaitingLocked(tuple, recordApp, sec, now.Add(rejectRetransmitGrace))
		}
		t.gauges.DroppedNotices++
		return false
	}
	t.rejectTotal++
	if app != "" {
		t.rejectApps[app]++
	}
	t.Emit(flowapi.Event{Type: "log", Message: "flow rejected", App: app})
	return true
}
func (t *Table) Stats() Gauges {
	t.mu.Lock()
	defer t.mu.Unlock()
	g := t.gauges
	g.AccountingApps, g.AccountingLines = len(t.totals.Apps), len(t.totals.Lines)
	g.PendingBytes = t.pendingBytes.Load()
	g.UDPReadBytes = t.udpReadBytes.Load()
	g.UDPReplyBytes = t.replyBytes.Load()
	g.UDPReplyPeakBytes = t.replyPeakBytes.Load()
	g.PendingPeakBytes = t.pendingPeakBytes.Load()
	g.DoubleReleases = t.doubleReleases.Load()
	g.EventsDropped = t.eventsDropped.Load()
	return g
}

// Receive storage is borrowed only after readability and is already charged
// to UDPReplyBytes. This gauge distinguishes it from per-socket adapter state.
func (t *Table) ObserveUDPRead(delta int) { t.udpReadBytes.Add(int64(delta)) }

func (t *Table) Events() <-chan flowapi.Event { return t.events }

// No control lock or reader is allowed on the forwarding path.
func (t *Table) Emit(event flowapi.Event) {
	if len(event.Message) > 4096 {
		event.Message = event.Message[:4096]
	}
	select {
	case t.events <- event:
	default:
		t.eventsDropped.Add(1)
	}
}

var _ flowapi.LineErrorObserver = (*Table)(nil)

// LineError reports that a connection app opened on line failed.
func (t *Table) LineError(line, app string, err error) {
	if !proxy.IsLineFault(err) {
		return
	}
	t.mu.Lock()
	t.balancer.noteFaultLocked(line, app, classifyDialFault(err), t.now())
	t.mu.Unlock()
	t.Emit(flowapi.Event{Type: "lineError", Line: line, Message: err.Error()})
}

var _ flowapi.SetupObserver = (*Table)(nil)

// LineConnected reports how long a successful outbound TCP dial on line took.
// Auto balancing compares it with earlier setups to the same destination to
// see whether the line's queue is full.
func (t *Table) LineConnected(line string, destination netip.Addr, took time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.balancer.noteSetupLocked(line, destination, took, t.now())
}

// LineProved reports that a check of line just reached the internet.
func (t *Table) LineProved(line string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.balancer.active && t.balancer.targets[line] {
		t.balancer.lineLocked(line).proved(t.now())
	}
}

func (t *Table) AutoBalanceStats() map[string]LineLoadStats {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	t.balancer.sampleLocked(now)
	return t.balancer.statsLocked(now)
}

func (t *Table) UnsupportedUDP(line, app string, packets uint64) {
	if packets == 0 {
		packets = 1
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.gauges.UnsupportedUDP += packets
	if line != "" && len(line) <= 64 {
		if _, ok := t.unsupportedLines[line]; ok || len(t.unsupportedLines) < maxUnsupportedLines {
			t.unsupportedLines[line] += packets
		}
	}
	if app != "" && len(app) <= 512 {
		if _, ok := t.unsupportedApps[app]; ok || len(t.unsupportedApps) < maxUnsupportedApps {
			t.unsupportedApps[app] += packets
		}
	}
}

func (t *Table) UnsupportedUDPStats() UnsupportedUDPSummary {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := UnsupportedUDPSummary{Total: t.gauges.UnsupportedUDP}
	if len(t.unsupportedLines) > 0 {
		out.Lines = make(map[string]uint64, len(t.unsupportedLines))
		for k, v := range t.unsupportedLines {
			out.Lines[k] = v
		}
	}
	if len(t.unsupportedApps) > 0 {
		out.Apps = make(map[string]uint64, len(t.unsupportedApps))
		for k, v := range t.unsupportedApps {
			out.Apps[k] = v
		}
	}
	return out
}
func (t *Table) Lookup(d time.Duration, err error, owner platform.Owner) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.gauges.LookupCount++
	t.gauges.LookupNanoseconds += uint64(max(d, 0))
	t.gauges.LookupHistogram[min(int(max(d, 0)/(100*time.Microsecond)), 200)]++
	if err != nil || owner.AppID == "" {
		t.gauges.LookupMisses++
	}
	if errors.Is(err, platform.ErrAmbiguous) {
		t.gauges.LookupAmbiguous++
	}
}
func (t *Table) Totals() Totals {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.totalsLocked()
}
func (t *Table) totalsLocked() Totals {
	v := Totals{Apps: map[string]Bytes{}, Lines: map[string]Bytes{}}
	for k, b := range t.totals.Apps {
		v.Apps[k] = b
	}
	for k, b := range t.totals.Lines {
		v.Lines[k] = b
	}
	for _, f := range t.flows {
		if f.resolved {
			up, down := f.up.Load(), f.down.Load()
			fold(v.Apps, f.record.Owner.AppID, up, down)
			fold(v.Lines, f.record.Line, up, down)
		}
	}
	return v
}

func fold(m map[string]Bytes, key string, up, down uint64) {
	b := m[key]
	b.Up += up
	b.Down += down
	m[key] = b
}

type Selector struct {
	IDs         []uint64   `json:"ids,omitempty"`
	Line        string     `json:"line,omitempty"`
	App         string     `json:"app,omitempty"`
	NotLine     string     `json:"notLine,omitempty"`
	Source      netip.Addr `json:"source,omitempty"`
	IPv6        bool       `json:"ipv6,omitempty"`
	OutsideOnly bool       `json:"outsideOnly,omitempty"`
}
type CloseResult struct {
	Closed int `json:"closed"`
	Failed int `json:"failed"`
	Gone   int `json:"gone"`
}

func (s Selector) Validate() error {
	if s.OutsideOnly {
		return errors.New("outside connections are handled by Control")
	}
	// App with NotLine moves an app: its flows on other lines. App alone cuts
	// it off: every flow it has.
	if s.NotLine != "" && s.App == "" {
		return errors.New("notLine requires an app")
	}
	n := 0
	if len(s.IDs) > 0 {
		n++
	}
	if s.Line != "" {
		n++
	}
	if s.App != "" {
		n++
	}
	if s.Source.IsValid() {
		n++
	}
	if s.IPv6 {
		n++
	}
	if n != 1 {
		return errors.New("select exactly one closure condition")
	}
	return nil
}
func (t *Table) CloseFlows(s Selector, before uint64) (CloseResult, error) {
	if err := s.Validate(); err != nil {
		return CloseResult{}, err
	}
	t.mu.Lock()
	if s.App != "" && t.policy != nil && t.policy.Predict(s.App).Distribution != nil {
		t.mu.Unlock()
		return CloseResult{}, errors.New("shared apps reconnect only outside connections through Control")
	}
	ids := map[uint64]bool{}
	for _, id := range s.IDs {
		ids[id] = true
	}
	result, cancels := t.closeLocked(func(id uint64, f *ticket) bool {
		r := f.record
		match := ids[id] || (s.Line != "" && r.Line == s.Line) || (s.App != "" && r.Owner.AppID == s.App && r.Line != s.NotLine && !(s.NotLine != "" && r.Place)) || f.matchesSource(s.Source) || (s.IPv6 && r.Destination.Addr().Is6())
		if match {
			delete(ids, id)
		}
		return match
	}, before)
	result.Gone = len(ids)
	t.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
	return result, nil
}

// CloseLineSource closes the flows of one physical line that use one of that
// line's local addresses: line and address must both match. A line event
// closes only that line's flows (SYSTEM-DESIGN 5.7), even when another line
// has the same address, as two routers handing out the same 192.168.1.x do.
// The protocol's Selector stays one condition; this is the platform's own.
func (t *Table) CloseLineSource(line string, source netip.Addr) CloseResult {
	if line == "" || !source.IsValid() {
		return CloseResult{}
	}
	t.mu.Lock()
	result, cancels := t.closeLocked(func(_ uint64, f *ticket) bool {
		return f.record.Line == line && f.matchesSource(source)
	}, 0)
	t.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
	return result
}

// closeLocked marks every live flow that matches as closing and returns the
// cancellations to run after t.mu is released. before, when not zero, keeps
// flows admitted at or after that apply point.
func (t *Table) closeLocked(match func(uint64, *ticket) bool, before uint64) (CloseResult, []context.CancelFunc) {
	var cancels []context.CancelFunc
	result := CloseResult{}
	for id, f := range t.flows {
		if f.retired || !match(id, f) {
			continue
		}
		r := f.record
		if before != 0 && r.Point >= before {
			continue
		}
		if r.Closing {
			continue
		}
		f.record.Closing = true
		result.Closed++
		if f.cancel != nil {
			cancels = append(cancels, f.cancel)
		}
	}
	return result, cancels
}
func (t *Table) CloseAll() {
	t.mu.Lock()
	var callbacks []context.CancelFunc
	for _, f := range t.flows {
		if f.retired {
			continue
		}
		f.record.Closing = true
		if f.cancel != nil {
			callbacks = append(callbacks, f.cancel)
		}
	}
	t.mu.Unlock()
	for _, cancel := range callbacks {
		cancel()
	}
}
func (f *ticket) matchesSource(source netip.Addr) bool {
	if !source.IsValid() {
		return false
	}
	if f.record.PhysicalSource == source {
		return true
	}
	// A device-bound wildcard UDP socket lets the OS choose its source for
	// each destination. Retire this line's same-family mappings, using the
	// addresses saved at admission even after policy replacement.
	if f.record.Protocol != "udp" || !f.record.PhysicalSource.IsUnspecified() || f.record.Source.Addr().Is6() != source.Is6() {
		return false
	}
	for _, a := range f.lineAddresses {
		if a == source {
			return true
		}
	}
	return false
}

func sorted(records []Record) {
	sort.Slice(records, func(i, j int) bool { return records[i].ID < records[j].ID })
}
