// Package engine is the control service's engine boundary. The lifecycle
// package implements it over IPC without exposing engine process internals.
package engine

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/kekawia/net-switch/internal/apps"
	"github.com/kekawia/net-switch/internal/engine/flows"
	"github.com/kekawia/net-switch/internal/engine/platform"
	"github.com/kekawia/net-switch/internal/engine/policy"
	"github.com/kekawia/net-switch/internal/engine/proxy"
	"github.com/kekawia/net-switch/internal/lines"
)

type Policy struct {
	Lines    []lines.Line `json:"lines"`
	AppLines apps.Pins    `json:"appLines"`
	// Places are left out when there are none, so policies without them are
	// unchanged on the wire.
	Places []AppPlaces `json:"places,omitempty"`
	// BlockedApps are the apps cut off from the internet, by the path or
	// identity a pin to them uses. Left out when there are none.
	BlockedApps []string `json:"blockedApps,omitempty"`
	// Limits are the speed limits that are on. Left out when there are none.
	Limits      []AppLimit        `json:"limits,omitempty"`
	Combine     bool              `json:"combine"`
	AutoBalance bool              `json:"autoBalance,omitempty"`
	Shares      lines.Shares      `json:"shares"`
	Blocked     []string          `json:"blocked"`
	Lanes       map[string]string `json:"lanes"`
	IPv6        bool              `json:"ipv6"`
	// LeftOut is, by line, what the route list of a VPN that takes all traffic
	// leaves out. Left out itself when nothing is.
	LeftOut map[string][]netip.Prefix `json:"leftOut,omitempty"`
}

// AppPlaces are one app's places on other lines, the app named by the same
// path a pin uses.
type AppPlaces struct {
	Path   string         `json:"path"`
	Places []policy.Place `json:"places"`
}

// AppLimit is one app's speed limit in bytes per second, 0 for none that way.
// Off keeps the numbers of a limit that was turned off.
type AppLimit struct {
	Path string `json:"path"`
	Down int64  `json:"down,omitempty"`
	Up   int64  `json:"up,omitempty"`
	Off  bool   `json:"off,omitempty"`
}

type Snapshot struct {
	Status          string
	Error           *string
	ProxyPort       *int
	StartedAt       time.Time
	StartedWith     *Policy
	Policy          Policy
	PID             int
	Instance        string
	AppliedRevision uint64
	AppliedHash     string
	AppliedAt       time.Time
	// AppliedPoint is the native engine's apply point for AppliedRevision. The
	// temporary adapter has no points and leaves it zero.
	AppliedPoint uint64 `json:"appliedPoint,omitempty"`
	FailureID    string `json:"failureId,omitempty"`
	// Reason classifies an error exit: "adapter-lost" is a clean exit 3 whose
	// cleanup completed (spec §5.1); it restarts without using the crash
	// budget until the fourth loss in ten minutes. Empty means ordinary failure.
	Reason      string                `json:"reason,omitempty"`
	VPNFirewall *platform.VPNFirewall `json:"vpnFirewall,omitempty"`
}

const ReasonAdapterLost = "adapter-lost"

// StartRefused is Start's result when the engine answered the start with an
// error and its instance kept running. It is a failed start attempt (spec §2:
// it counts toward the backoff and the five-failure latch), and it is counted
// exactly once, by the caller of Start, from this value. Status reads of the
// still-running instance show the error but never count: only instance-ending
// outcomes carry a FailureID.
type StartRefused struct {
	Instance string
	Attempt  uint64
	Err      error
}

func (e *StartRefused) Error() string { return e.Err.Error() }
func (e *StartRefused) Unwrap() error { return e.Err }

type Revision struct {
	Number uint64 `json:"n"`
	Hash   string `json:"sha256"`
	Policy Policy `json:"policy"`
}
type Acknowledgement struct {
	Number    uint64    `json:"n"`
	Hash      string    `json:"sha256"`
	Instance  string    `json:"engineInstanceId"`
	AppliedAt time.Time `json:"appliedAt"`
	// Point is the native apply point; closure cutoffs are expressed in it.
	Point uint64 `json:"point,omitempty"`
}
type CloseRequest struct {
	OperationID   string    `json:"opId"`
	Line          string    `json:"line"`
	Instance      string    `json:"engineInstanceId"`
	StartedBefore time.Time `json:"startedBefore"`
	// StartedBeforePoint is the native cutoff: only flows admitted before this
	// apply point in this engine instance are closed (spec §3.3).
	StartedBeforePoint uint64 `json:"startedBeforePoint,omitempty"`
	// BeforeRevision names the apply point while its timestamp is not yet known.
	BeforeRevision uint64 `json:"startedBeforeRevision,omitempty"`
	// The temporary adapter also pins IDs because Clash has no revision-based
	// flow identity. The real engine can enforce the apply-point cutoff itself.
	ConnectionIDs []string `json:"connectionIds"`
	// App, when set, closes every connection of one app, by the path or
	// identity a pin to it uses: cutting an app off closes even the ones it
	// opened after Control last listed them.
	App string `json:"app,omitempty"`
	// NotLine, when set with App, limits the closure to the app's flows on
	// other lines, moving it onto NotLine with StartedBeforePoint.
	NotLine string `json:"notLine,omitempty"`
}
type CloseResult struct{ Closed, Failed, Gone int }

type Outcome string

const (
	OK          Outcome = "ok"
	LineFailed  Outcome = "lineFailed"
	Unavailable Outcome = "engineUnavailable"
)

type ProbeRequest struct {
	OperationID string
	Line        string
	Index       uint32
	Target      string
	Quick       bool
	Custom      bool
}
type ProbeResult struct {
	Outcome Outcome  `json:"outcome"`
	Delay   *float64 `json:"delay"`
	// Kind is "quick" (TCP connect) or "full" (HTTPS). Control accepts a result
	// only when it matches the kind it asked for: a quick pass never restores
	// a line that needs a full check.
	Kind string `json:"kind,omitempty"`
	// Instance is the engine instance that answered. A result from an instance
	// that is no longer current is dropped.
	Instance string `json:"engineInstanceId,omitempty"`
	// Error is why a failed check failed, for the log.
	Error string `json:"error,omitempty"`
}
type Connection struct {
	apps.Connection
	// Host is the destination name when the engine knows one, otherwise the
	// destination address of a flow whose upstream connection is established.
	// It is empty for flows still connecting, so they never count as evidence.
	Host string
	// TCP marks a TCP flow. Its established upstream means its server answered;
	// a UDP flow's upstream is established before any answer arrives.
	TCP bool
	// QUIC marks a UDP flow on port 443 (HTTP/3 / QUIC). Web and download
	// clients reopen reset QUIC streams like TCP; other UDP stays untouched.
	QUIC bool
	// Lane is the chosen lane before failover (native engine only).
	Lane string
	// Place is true when an app place rule selected Lane.
	Place bool
	// Destination is the remote IP and port (native engine only).
	Destination netip.AddrPort
	// Name is the sniffed site name when the engine read one for places.
	Name string
}

// Counter is a cumulative byte count within one accounting generation. A new
// generation for the same identity starts at zero only after the old, idle one
// was acknowledged.
type Counter struct {
	Up, Down   uint64
	Generation string
}

// TotalsPage is one page of the engine's exact per-app and per-line accounting.
// Every page of one read shares the receipt; the first call freezes the counters.
type TotalsPage struct {
	Instance string
	Apps     map[string]Counter
	Lines    map[string]Counter
	Cursor   string
	Receipt  string
	Count    int
}

// ErrNoAccounting means this engine has no paged accounting (the temporary
// adapter). Control then keeps today's adapter-counter usage only.
var ErrNoAccounting = errors.New("engine has no paged accounting")

// Accounting is optional. Control durably commits every page's high-water marks
// before AckTotals, so a lost acknowledgement is retried with the same opId and
// an expired receipt is followed by a fresh, equally safe full read.
type Accounting interface {
	Totals(ctx context.Context, cursor string) (TotalsPage, error)
	AckTotals(ctx context.Context, opID, receipt string) error
}

type ProxyTestRequest struct {
	Line     platform.ProxyLine
	Username string
	Password string
	Target   string
}

// ProxyRuntime is optional on Engine implementations that support native
// outbound proxy credential sync, isolated proxy testing, and UDP drop stats.
type ProxyRuntime interface {
	SyncProxyCredentials(ctx context.Context, creds map[string]proxy.Credentials) error
	TestProxyLine(ctx context.Context, req ProxyTestRequest) (platform.ProxyTestResult, error)
	ReadUnsupportedUDP(ctx context.Context) (flows.UnsupportedUDPSummary, error)
}

// Apply acknowledges only after the adapter has applied all parts of a policy.
// Policy closures name their revision before Apply; acknowledgement resolves
// its cutoff. Explicit selections such as Reconnect retain their original time.
type Engine interface {
	Snapshot() Snapshot
	// Fail reports a control-side prerequisite failure without starting the engine.
	// Fail shows an error Control decided (the latch, missing rights). It is
	// display only: no instance ended, so it must never produce a FailureID.
	Fail(error)
	Start(context.Context, Policy) error
	Stop(context.Context) error
	Apply(context.Context, Revision) (Acknowledgement, error)
	CloseFlows(context.Context, CloseRequest) (CloseResult, error)
	Connections(context.Context) ([]Connection, error)
	Probe(context.Context, ProbeRequest) ProbeResult
}
