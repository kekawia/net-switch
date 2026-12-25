package lifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/apppath"
	"github.com/kekawia/net-switch/internal/apps"
	ce "github.com/kekawia/net-switch/internal/control/engine"
	"github.com/kekawia/net-switch/internal/engine/flowapi"
	"github.com/kekawia/net-switch/internal/engine/flows"
	"github.com/kekawia/net-switch/internal/engine/host"
	"github.com/kekawia/net-switch/internal/engine/platform"
	"github.com/kekawia/net-switch/internal/engine/policy"
	"github.com/kekawia/net-switch/internal/engine/protocol"
	"github.com/kekawia/net-switch/internal/lines"
	"github.com/kekawia/net-switch/internal/localipc"
	"github.com/kekawia/net-switch/internal/service"
)

// nativeRuntime stands in for the engine behind the real protocol server: a
// real flow table, a live state and a configured prober. No TUN, no service.
type nativeRuntime struct {
	table   *flows.Table
	state   atomic.Value
	started time.Time
	starts  atomic.Int64
	// refuseStart, when set, makes every start fail the way the engine's
	// durable write or compile step can, with the instance staying alive and
	// reporting the error as its status.
	refuseStart atomic.Value
	lastError   atomic.Value
	// refusing, when set, is closed once a refused start has recorded its
	// error and before the refusal is answered; gate then holds the answer.
	refusing chan struct{}
	gate     chan struct{}
	// slow, when set, is what a start does first, and can end it.
	slow     func(context.Context) error
	firewall atomic.Pointer[platform.VPNFirewall]
}

// VPNFirewall is known once a start ran into it, as in the engine.
func (r *nativeRuntime) VPNFirewall() *platform.VPNFirewall {
	if r.starts.Load() == 0 {
		return nil
	}
	return r.firewall.Load()
}

func (r *nativeRuntime) Start(ctx context.Context, v policy.Revision) (policy.Applied, error) {
	r.starts.Add(1)
	if r.slow != nil {
		if err := r.slow(ctx); err != nil {
			return policy.Applied{}, err
		}
	}
	if refuse, _ := r.refuseStart.Load().(refusal); refuse.err != nil {
		r.state.Store("error")
		r.lastError.Store(refuse.err.Error())
		if r.refusing != nil {
			close(r.refusing)
			r.refusing = nil
			<-r.gate
		}
		return policy.Applied{}, refuse.err
	}
	a, err := r.table.Apply(v)
	if err == nil {
		r.state.Store("on")
		r.lastError.Store("")
	}
	return a, err
}

type refusal struct{ err error }

func (r *nativeRuntime) LastError() string {
	s, _ := r.lastError.Load().(string)
	return s
}
func (r *nativeRuntime) Apply(_ context.Context, v policy.Revision) (policy.Applied, error) {
	return r.table.Apply(v)
}
func (r *nativeRuntime) Stop(context.Context) error {
	r.table.Unload()
	r.table.CloseAll()
	r.state.Store("off")
	return nil
}
func (r *nativeRuntime) LiveState() (string, time.Time) {
	s, _ := r.state.Load().(string)
	if s == "" {
		s = "off"
	}
	return s, r.started
}

type nativeProber struct {
	kind func(platform.ProbeRequest) string
}

func (p nativeProber) Probe(context.Context, string, string) (platform.ProbeResult, error) {
	return platform.ProbeResult{}, errors.New("named operators are not used by the native client")
}
func (p nativeProber) ProbeConfigured(_ context.Context, _ string, r platform.ProbeRequest) (platform.ProbeResult, error) {
	kind := "full"
	if r.Quick {
		kind = "quick"
	}
	if p.kind != nil {
		kind = p.kind(r)
	}
	latency := 18.5
	return platform.ProbeResult{OK: true, Kind: kind, Outcome: "ok", LatencyMS: &latency}, nil
}

type nativeFixture struct {
	server  *protocol.Server
	runtime *nativeRuntime
	remote  *Remote
	status  service.Status
	outcome host.Outcome
	logMu   sync.Mutex
	logs    []string
	dialMu  sync.Mutex
}

func newNativeFixture(t *testing.T, prober platform.Prober) *nativeFixture {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	table := flows.New(flows.Defaults(), nil)
	runtime := &nativeRuntime{table: table, started: time.Date(2026, 10, 24, 9, 0, 0, 0, time.UTC)}
	server := protocol.New(runtime, table, prober)
	f := &nativeFixture{server: server, runtime: runtime}
	remote := NewRemote(ctx, func(message string) {
		f.logMu.Lock()
		defer f.logMu.Unlock()
		f.logs = append(f.logs, message)
	})
	var serving sync.WaitGroup
	closed := false
	remote.dial = func(context.Context, localipc.Endpoint) (*localipc.Conn, error) {
		f.dialMu.Lock()
		defer f.dialMu.Unlock()
		if closed {
			return nil, context.Canceled
		}
		server := f.server
		left, right := net.Pipe()
		serving.Add(1)
		go func() { defer serving.Done(); _ = server.Serve(ctx, left) }()
		return &localipc.Conn{ReadWriteCloser: right}, nil
	}
	remote.startService = func(context.Context, string) error { return nil }
	remote.queryService = func(string) (service.Status, error) {
		f.dialMu.Lock()
		defer f.dialMu.Unlock()
		return f.status, nil
	}
	remote.waitStopped = func(context.Context, string) error { return nil }
	remote.outcome = func(string) (host.Outcome, error) {
		f.dialMu.Lock()
		defer f.dialMu.Unlock()
		return f.outcome, nil
	}
	remote.forceStop = func(context.Context, string) error { return errors.New("unexpected forced stop") }
	t.Cleanup(func() {
		f.dialMu.Lock()
		closed = true
		cancel()
		f.dialMu.Unlock()
		remote.mu.Lock()
		rpc := remote.rpc
		remote.mu.Unlock()
		if rpc != nil {
			rpc.Close()
		}
		done := make(chan struct{})
		go func() { serving.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("native fixture server did not join")
		}
		awaitRecovery(t, remote, func() bool { return !remote.recovering })
	})
	f.remote = remote
	f.status = service.Status{Running: true, PID: 4242}
	return f
}

func (f *nativeFixture) setService(status service.Status, outcome host.Outcome) {
	f.dialMu.Lock()
	f.status, f.outcome = status, outcome
	f.dialMu.Unlock()
}

func (f *nativeFixture) hasLog(fragment string) bool {
	f.logMu.Lock()
	defer f.logMu.Unlock()
	for _, message := range f.logs {
		if strings.Contains(message, fragment) {
			return true
		}
	}
	return false
}

func testPolicy() ce.Policy {
	return ce.Policy{
		Lines:    []lines.Line{{ID: "a1", Alias: "Ethernet"}, {ID: "b2", Alias: "Wi-Fi"}, {ID: "c3", Alias: "LTE"}},
		AppLines: apps.Pins{{Path: `C:\Games\game.exe`, LineID: "b2"}, {Path: `C:\Old\gone.exe`, LineID: "zz"}},
		Combine:  true,
		Shares:   lines.Shares{{ID: "a1", Value: 12}, {ID: "b2", Value: 8}},
		Lanes:    map[string]string{"a1": "a1", "b2": "b2", "c3": "a1"},
		Blocked:  []string{"c3"},
		IPv6:     false,
	}
}

func testRevision(n uint64) ce.Revision {
	p := testPolicy()
	return ce.Revision{Number: n, Hash: "control-hash-" + strconv.FormatUint(n, 10), Policy: p}
}

// Control attaches to the native engine when it advertises the native
// capabilities ("revisions", "lease", "flows", "totals", "stats").
func TestRemoteAttachesToTheNativeEngine(t *testing.T) {
	f := newNativeFixture(t, nativeProber{})
	ctx := context.Background()
	if err := f.remote.Attach(ctx, false); err != nil {
		t.Fatal("native attach refused:", err)
	}
	s := f.remote.Snapshot()
	if s.Status != "off" || s.Instance != f.server.Instance || s.PID == 0 {
		t.Fatalf("hello status not mapped: %+v", s)
	}
}

// The M2 dialer writes a one-byte impersonation primer before the JSON. The
// native host's pipe carries plain newline JSON and rejects that byte on the
// first exchange, which is what the installed proof hit on Windows.
func TestNativeInstallDialsWithoutThePrimer(t *testing.T) {
	ctx := context.Background()
	primed := func(inner func(context.Context, localipc.Endpoint) (*localipc.Conn, error)) func(context.Context, localipc.Endpoint) (*localipc.Conn, error) {
		return func(ctx context.Context, e localipc.Endpoint) (*localipc.Conn, error) {
			c, err := inner(ctx, e)
			if err != nil {
				return nil, err
			}
			if _, err := c.Write([]byte{0}); err != nil { // the M2 primer byte
				c.Close()
				return nil, err
			}
			return c, nil
		}
	}
	// Through the real server's transport framing: the primer corrupts hello.
	f := newNativeFixture(t, nativeProber{})
	native := f.remote.dial
	f.remote.dial = primed(native)
	if err := f.remote.Attach(ctx, false); err == nil || !strings.Contains(err.Error(), "invalid character") {
		t.Fatal("native transport accepted the M2 primer byte", err)
	}
	f.remote.dial = native
	if err := f.remote.Attach(ctx, false); err != nil {
		t.Fatal("native dial without primer refused", err)
	}
}

func TestRemoteRefusesEnginesMissingRequiredCapabilities(t *testing.T) {
	if adapter, err := nativeDialect([]string{"revisions", "lease", "status"}); err == nil || adapter {
		t.Fatal("an engine without paged accounting was accepted", adapter, err)
	}
	if adapter, err := nativeDialect([]string{"singbox-adapter-v1", "revisions", "lease"}); err == nil || adapter {
		t.Fatal("adapter-only capabilities must be rejected by native Control", adapter, err)
	}
}

// Pins must name the identity the engine itself gives the app: the platform's
// own normalisation (Linux keeps case), plus sandbox identities (Flatpak, Snap,
// AppImage) the engine reported for that path, which no path rule can derive.
func TestNativeRevisionUsesTheEnginesAppIdentity(t *testing.T) {
	if got := engineAppIdentityWith("/opt/Game/Game", apppath.Linux); got != "/opt/Game/Game" {
		t.Fatalf("Linux identity folded case or separators: %q", got)
	}
	if got := engineAppIdentityWith(`C:\Games\Game.exe`, apppath.Windows); got != apps.AppKey(`C:\Games\Game.exe`) {
		t.Fatalf("Windows identity differs from the owner lookup's key: %q", got)
	}
	// A pin stores the exact identity the user selected. Two Flatpaks share
	// /app/bin/game: pinning one must never pin the other or the plain path.
	rev := testRevision(3)
	rev.Policy.AppLines = apps.Pins{{Path: "flatpak:org.example.Game", LineID: "b2"}, {Path: "snap:other", LineID: "a1"}, {Path: "/opt/Plain/App", LineID: "a1"}}
	native, err := nativeRevision(rev)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"flatpak:org.example.Game": "b2", "snap:other": "a1", engineAppIdentity("/opt/Plain/App"): "a1"}
	if len(native.Config.AppLines) != len(want) {
		t.Fatalf("pins inferred or lost: %+v", native.Config.AppLines)
	}
	for id, line := range want {
		if native.Config.AppLines[id] != line {
			t.Fatalf("pin %q bound to %q, want %q (%+v)", id, native.Config.AppLines[id], line, native.Config.AppLines)
		}
	}
	if _, inferred := native.Config.AppLines["flatpak:org.example.Other"]; inferred {
		t.Fatal("an unrelated app sharing the path was pinned")
	}
	// The compiled hash depends on the durable revision alone, so a Control
	// restart (a fresh client, no flow history) produces the same revision.
	again, err := nativeRevision(rev)
	if err != nil || again.Hash != native.Hash {
		t.Fatal("sandbox pins changed the hash across a restart", err, again.Hash, native.Hash)
	}
	f := newNativeFixture(t, nativeProber{})
	ctx := context.Background()
	f.remote.Restore(&rev)
	if err := f.remote.Start(ctx, rev.Policy); err != nil {
		t.Fatal(err)
	}
	restarted := NewRemote(ctx, func(string) {})
	restarted.dial, restarted.queryService, restarted.outcome = f.remote.dial, f.remote.queryService, f.remote.outcome
	restarted.Restore(&rev)
	if err := restarted.Attach(ctx, false); err != nil {
		t.Fatal(err)
	}
	if s := restarted.Snapshot(); s.AppliedHash != rev.Hash || len(s.Policy.AppLines) != 3 {
		t.Fatalf("reattach after restart did not recognise its own revision with sandbox pins: %+v", s)
	}
}

func TestNativeRevisionIsAPureFunctionOfControlsPolicy(t *testing.T) {
	native, err := nativeRevision(testRevision(7))
	if err != nil {
		t.Fatal(err)
	}
	if native.N != 7 || native.Hash != policy.Hash(native.Config) {
		t.Fatal("revision number or hash wrong", native.N, native.Hash)
	}
	c := native.Config
	if len(c.Lines) != 3 || c.Lines[0].ID != "a1" || c.Lines[0].Interface != "Ethernet" || len(c.Lines[0].Addresses) != 0 || c.Lines[1].Interface != "Wi-Fi" {
		t.Fatalf("lines bind by alias: %+v", c.Lines)
	}
	// The key is this OS's engine identity (Windows folds case, Linux keeps
	// it), so the expectation comes from the same normaliser the client uses.
	if c.AppLines[engineAppIdentity(`C:\Games\game.exe`)] != "b2" || len(c.AppLines) != 1 {
		t.Fatalf("pins must use the engine's app key and drop unknown lines: %+v", c.AppLines)
	}
	if c.Shares["a1"] != 12_000_000 || c.Shares["b2"] != 8_000_000 || c.Lanes["c3"] != "a1" || len(c.Blocked) != 1 || c.Blocked[0] != "c3" || c.Combine != true {
		t.Fatalf("shares, lanes or blocked set lost: %+v", c)
	}
	if _, err := policy.Compile(native); err != nil {
		t.Fatal("the engine would refuse the compiled config:", err)
	}
	again, _ := nativeRevision(testRevision(7))
	if again.Hash != native.Hash {
		t.Fatal("translation is not deterministic")
	}
}

func TestNativeStartApplyAndSnapshotCarryPoints(t *testing.T) {
	f := newNativeFixture(t, nativeProber{})
	ctx := context.Background()
	rev := testRevision(1)
	f.remote.Restore(&rev)
	if err := f.remote.Start(ctx, rev.Policy); err != nil {
		t.Fatal(err)
	}
	s := f.remote.Snapshot()
	if s.Status != "on" || s.AppliedRevision != 1 || s.AppliedHash != rev.Hash || s.AppliedPoint == 0 || s.StartedWith == nil || len(s.Policy.Lines) != 3 {
		t.Fatalf("snapshot after start: %+v", s)
	}
	next := testRevision(2)
	next.Policy.IPv6 = true
	ack, err := f.remote.Apply(ctx, next)
	if err != nil {
		t.Fatal(err)
	}
	if ack.Number != 2 || ack.Hash != next.Hash || ack.Point <= s.AppliedPoint || ack.Instance != f.server.Instance {
		t.Fatalf("acknowledgement lacks Control's hash or a later point: %+v", ack)
	}
	if after := f.remote.Snapshot(); after.AppliedPoint != ack.Point || !after.Policy.IPv6 {
		t.Fatalf("snapshot did not follow the apply: %+v", after)
	}
	// A refused start (engine already loaded a conflicting revision 2) stays
	// attached and leaves the engine's status in charge, not the transport.
	conflict := testRevision(2)
	f.remote.Restore(&conflict)
	if err := f.remote.Start(ctx, conflict.Policy); err == nil {
		t.Fatal("same number, different policy must be refused")
	}
	if f.remote.Snapshot().Status != "on" {
		t.Fatal("a refused apply disconnected or failed a live engine")
	}
}

func TestNativeFlowsKeepTheChainShapeAndEstablishedHostsOnly(t *testing.T) {
	f := newNativeFixture(t, nativeProber{})
	ctx := context.Background()
	rev := testRevision(1)
	f.remote.Restore(&rev)
	if err := f.remote.Start(ctx, rev.Policy); err != nil {
		t.Fatal(err)
	}
	tuple := platform.Tuple{Source: netip.MustParseAddrPort("198.18.0.2:40000"), Destination: netip.MustParseAddrPort("203.0.113.7:443")}
	established, err := f.runtime.table.Begin("tcp", tuple)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := established.Resolve(platform.Owner{AppID: "game", Path: `C:\Games\game.exe`}); err != nil {
		t.Fatal(err)
	}
	established.Established(netip.MustParseAddr("192.0.2.10"))
	established.Add(300, 700)
	tuple.Source = netip.MustParseAddrPort("198.18.0.2:40001")
	connecting, err := f.runtime.table.Begin("tcp", tuple)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := connecting.Resolve(platform.Owner{AppID: "game", Path: `C:\Games\game.exe`}); err != nil {
		t.Fatal(err)
	}
	got, err := f.remote.Connections(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("expected two flows, got %+v", got)
	}
	byHost := map[string]ce.Connection{}
	for _, c := range got {
		byHost[c.Host] = c
	}
	e, ok := byHost["203.0.113.7"]
	if !ok || e.Metadata.ProcessPath != `C:\Games\game.exe` || e.Upload != 300 || e.Download != 700 || len(e.Chains) != 1 || e.Start == "" {
		t.Fatalf("established flow mapped wrongly: %+v", e)
	}
	// The combining policy spreads these unpinned flows over a1 and b2; the
	// record must name whichever line the engine chose, in Control's shape.
	line := apps.ConnectionLine(&e.Connection)
	if line == nil || (*line != "a1" && *line != "b2") {
		t.Fatalf("Control's line reader cannot read the native record: %+v", e.Chains)
	}
	if c, ok := byHost[""]; !ok || apps.ConnectionLine(&c.Connection) == nil {
		t.Fatalf("a connecting flow must list its line but no host: %+v", got)
	}
	// A later revision's apply point selects exactly the flows admitted before
	// it: closure by line with that point closes them and spares newer ones.
	next := testRevision(2)
	ack, err := f.remote.Apply(ctx, next)
	if err != nil || ack.Point == 0 {
		t.Fatal(ack, err)
	}
	tuple.Source = netip.MustParseAddrPort("198.18.0.2:40002")
	newer, err := f.runtime.table.Begin("tcp", tuple)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newer.Resolve(platform.Owner{AppID: "game", Path: `C:\Games\game.exe`}); err != nil {
		t.Fatal(err)
	}
	result, err := f.remote.CloseFlows(ctx, ce.CloseRequest{OperationID: "cut", Line: *line, StartedBeforePoint: ack.Point, Instance: f.server.Instance})
	if err != nil || result.Closed < 1 || result.Failed != 0 {
		t.Fatal("line closure by point", result, err)
	}
	// Without a forwarding goroutine the closed records stay listed as closing;
	// the newer flow, admitted after the point, must not be among them.
	page, err := f.runtime.table.Page("")
	if err != nil {
		t.Fatal(err)
	}
	closing := 0
	for _, r := range page.Flows {
		if r.Closing {
			closing++
		}
		if r.Source.Port() == 40002 && r.Closing {
			t.Fatal("closure by point touched the newer flow")
		}
	}
	if closing != result.Closed {
		t.Fatalf("closed %d but %d records are closing", result.Closed, closing)
	}
	if _, err := f.remote.CloseFlows(ctx, ce.CloseRequest{OperationID: "nocut", Line: "a1"}); err == nil {
		t.Fatal("a line closure without its cutoff was sent")
	}
	if _, err := f.remote.CloseFlows(ctx, ce.CloseRequest{OperationID: "ids", Instance: f.server.Instance, ConnectionIDs: []string{e.ID}}); err != nil {
		t.Fatal("closure by native flow ids", err)
	}
	if _, err := f.remote.CloseFlows(ctx, ce.CloseRequest{OperationID: "noinst", ConnectionIDs: []string{e.ID}}); err == nil {
		t.Fatal("a closure without its engine instance was sent")
	}
	// Cutting an app off: once the policy refuses its new flows, a closure
	// by the path Control saved closes every flow the app has, through the
	// identity the engine gave it.
	cutPath := `C:\Games\Cut.exe`
	tuple.Source = netip.MustParseAddrPort("198.18.0.2:40003")
	cut, err := f.runtime.table.Begin("tcp", tuple)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cut.Resolve(platform.Owner{AppID: engineAppIdentity(cutPath), Path: cutPath}); err != nil {
		t.Fatal(err)
	}
	// A speed limit holds the app's open flow from the moment it is applied.
	limited := testRevision(3)
	limited.Policy.Limits = []ce.AppLimit{{Path: cutPath, Down: 1 << 20}}
	if _, err := f.remote.Apply(ctx, limited); err != nil {
		t.Fatal(err)
	}
	if held := flowapi.LimitOf(cut); held.Way(false).Queue() == 0 || held.Way(true).Queue() != 0 {
		t.Fatal("the app's open flow is not held to the download limit alone")
	}
	blocked := testRevision(4)
	blocked.Policy.BlockedApps = []string{cutPath}
	if _, err := f.remote.Apply(ctx, blocked); err != nil {
		t.Fatal(err)
	}
	result, err = f.remote.CloseFlows(ctx, ce.CloseRequest{OperationID: "cutoff", Instance: f.server.Instance, App: cutPath})
	if err != nil || result.Closed != 1 || result.Failed != 0 {
		t.Fatal("closure of a cut-off app", result, err)
	}
}

func TestNativeProbeCarriesKindAndInstance(t *testing.T) {
	f := newNativeFixture(t, nativeProber{kind: func(r platform.ProbeRequest) string { return "quick" }})
	ctx := context.Background()
	rev := testRevision(1)
	f.remote.Restore(&rev)
	if err := f.remote.Start(ctx, rev.Policy); err != nil {
		t.Fatal(err)
	}
	full := f.remote.Probe(ctx, ce.ProbeRequest{OperationID: "p1", Line: "a1", Target: "1.1.1.1:443"})
	if full.Outcome != ce.OK || full.Kind != "quick" || full.Instance != f.server.Instance || full.Delay == nil || *full.Delay != 18.5 {
		t.Fatalf("probe result not carried: %+v", full)
	}
	// An engine answering a quick check for a full request is visible to
	// Control's acceptance rule through Kind; the client reports, it does not
	// hide. The pure control tests prove the rejection.
	quick := f.remote.Probe(ctx, ce.ProbeRequest{OperationID: "p2", Line: "a1", Target: "1.1.1.1:443", Quick: true})
	if quick.Kind != "quick" {
		t.Fatalf("quick probe kind lost: %+v", quick)
	}
}

func TestNativeTotalsAndAcknowledgementOverTheWire(t *testing.T) {
	f := newNativeFixture(t, nativeProber{})
	ctx := context.Background()
	rev := testRevision(1)
	f.remote.Restore(&rev)
	if err := f.remote.Start(ctx, rev.Policy); err != nil {
		t.Fatal(err)
	}
	tuple := platform.Tuple{Source: netip.MustParseAddrPort("198.18.0.2:40000"), Destination: netip.MustParseAddrPort("203.0.113.7:443")}
	ticket, err := f.runtime.table.Begin("tcp", tuple)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ticket.Resolve(platform.Owner{AppID: "game"}); err != nil {
		t.Fatal(err)
	}
	ticket.Add(11, 22)
	ticket.Close()
	page, err := f.remote.Totals(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	var lineDown uint64
	for _, c := range page.Lines {
		lineDown += c.Down
	}
	if page.Instance != f.server.Instance || page.Receipt == "" || page.Cursor != "" || page.Apps["game"].Up != 11 || page.Apps["game"].Down != 22 || lineDown != 22 {
		t.Fatalf("totals page: %+v", page)
	}
	if err := f.remote.AckTotals(ctx, "ack-"+page.Receipt, page.Receipt); err != nil {
		t.Fatal("ack over the wire", err)
	}
	if err := f.remote.AckTotals(ctx, "ack-"+page.Receipt, page.Receipt); err != nil {
		t.Fatal("a repeated acknowledgement with the same opId must be idempotent", err)
	}
	after, err := f.remote.Totals(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, kept := after.Apps["game"]; kept {
		t.Fatal("acknowledged idle identity was not retired", after)
	}
}

// A closure Core checked against one instance must never reach a replacement:
// flow ids are per instance and a new engine reuses them.
func TestClosureIsFencedToItsOriginalInstance(t *testing.T) {
	f := newNativeFixture(t, nativeProber{})
	ctx := context.Background()
	rev := testRevision(1)
	f.remote.Restore(&rev)
	if err := f.remote.Start(ctx, rev.Policy); err != nil {
		t.Fatal(err)
	}
	tuple := platform.Tuple{Source: netip.MustParseAddrPort("198.18.0.2:40000"), Destination: netip.MustParseAddrPort("203.0.113.7:443")}
	ticket, err := f.runtime.table.Begin("tcp", tuple)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ticket.Resolve(platform.Owner{AppID: "game"}); err != nil {
		t.Fatal(err)
	}
	// The intent was recorded against an engine that has since been replaced
	// by the attached one; its flow id 1 now names an unrelated new flow.
	old := ce.CloseRequest{OperationID: "stale", Instance: "replaced-" + f.server.Instance, ConnectionIDs: []string{"1"}}
	if _, err := f.remote.CloseFlows(ctx, old); err == nil {
		t.Fatal("closure for a replaced instance was sent to the current engine")
	}
	page, err := f.runtime.table.Page("")
	if err != nil || len(page.Flows) != 1 || page.Flows[0].Closing {
		t.Fatal("the unrelated new flow was touched", page.Flows, err)
	}
	// Replacement between Core's check and the send: the request carries the
	// captured instance, so the engine itself fences it even without Core.
	f.remote.mu.Lock()
	f.remote.instance = "replaced-mid-closure"
	f.remote.mu.Unlock()
	if _, err := f.remote.CloseFlows(ctx, ce.CloseRequest{OperationID: "mid", Instance: "replaced-mid-closure", ConnectionIDs: []string{"1"}}); err == nil {
		t.Fatal("engine accepted a closure fenced to another instance")
	}
	page, _ = f.runtime.table.Page("")
	if len(page.Flows) != 1 || page.Flows[0].Closing {
		t.Fatal("the fenced closure closed a flow", page.Flows)
	}
}

// A native engine that failed or lost its adapter while Control was down is
// classified from its retained outcome at Control startup, before any hello.
func TestRetainedNativeExitIsClassifiedAtStartup(t *testing.T) {
	f := newNativeFixture(t, nativeProber{})
	data := t.TempDir()
	instance := "0123456789abcdef0123456789abcdef"
	// A plain write stands in for the service's ACL-protected durable save,
	// which needs the SYSTEM identity this pure test does not have.
	if _, err := host.Open(filepath.Join(data, "engine-state.json"), instance, func(r host.Record) error {
		b, err := json.Marshal(r)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(data, "engine-state.json"), b, 0600)
	}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	f.status = service.Status{Stopped: true, Cleanup: "complete", ExitKnown: true, ExitCode: 3}
	f.outcome = host.Outcome{Instance: instance, State: "complete", Reason: "adapter lost"}
	if err := f.remote.classifyRetainedExit(ctx, data); err != nil {
		t.Fatal(err)
	}
	if s := f.remote.Snapshot(); s.Status != "error" || s.Reason != ce.ReasonAdapterLost || s.FailureID != instance || s.Instance != instance {
		t.Fatalf("retained adapter loss not classified: %+v", s)
	}
	// A plain failure counts; the stand-in's exit-reason file is not involved.
	plain := newNativeFixture(t, nativeProber{})
	plain.status = service.Status{Stopped: true, Cleanup: "complete", ExitKnown: true, ExitCode: 1}
	plain.outcome = host.Outcome{Instance: instance, State: "complete", Reason: "failure"}
	if err := plain.remote.classifyRetainedExit(ctx, data); err != nil {
		t.Fatal(err)
	}
	if s := plain.remote.Snapshot(); s.Status != "error" || s.Reason != "" || s.FailureID != instance {
		t.Fatalf("retained failure not classified: %+v", s)
	}
	// A lease expiry while Control was down is routing off, not a failure, and
	// a running engine is left for the attach path.
	off := newNativeFixture(t, nativeProber{})
	off.status = service.Status{Stopped: true, Cleanup: "complete", ExitKnown: true}
	off.outcome = host.Outcome{Instance: instance, State: "complete", Reason: "lease-expired"}
	if err := off.remote.classifyRetainedExit(ctx, data); err != nil || off.remote.Snapshot().Status != "off" {
		t.Fatal("lease expiry counted", off.remote.Snapshot(), err)
	}
	// A deliberate stop that completed before Control crashed is off, not a
	// spent failure: resume follows the journaled routing intent instead.
	stopped := newNativeFixture(t, nativeProber{})
	stopped.status = service.Status{Stopped: true, Cleanup: "complete", ExitKnown: true}
	stopped.outcome = host.Outcome{Instance: instance, State: "complete", Reason: "stop"}
	if err := stopped.remote.classifyRetainedExit(ctx, data); err != nil || stopped.remote.Snapshot().Status != "off" || stopped.remote.Snapshot().FailureID != "" {
		t.Fatal("clean retained stop counted", stopped.remote.Snapshot(), err)
	}
	running := newNativeFixture(t, nativeProber{})
	running.status = service.Status{Running: true, PID: 7}
	if err := running.remote.classifyRetainedExit(ctx, data); err != nil || running.remote.Snapshot().Status != "off" || running.remote.instance != "" {
		t.Fatal("a running engine was classified", running.remote.Snapshot(), err)
	}
	if err := running.remote.classifyRetainedExit(ctx, t.TempDir()); err != nil {
		t.Fatal("a folder without a native record must be ignored", err)
	}
}

// The engine's service-initiated stop record is acknowledged on the connection
// that received it, so cleanup does not wait out the delivery timeout.
func TestTerminalRecordIsAcknowledged(t *testing.T) {
	f := newNativeFixture(t, nativeProber{})
	ctx := context.Background()
	rev := testRevision(1)
	f.remote.Restore(&rev)
	if err := f.remote.Start(ctx, rev.Policy); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	cleanup, delivery := f.server.StopWithReason(ctx, "adapter lost", nil)
	if cleanup != nil || delivery != nil {
		t.Fatal("terminal record not acknowledged", cleanup, delivery)
	}
	if elapsed := time.Since(started); elapsed >= protocol.TerminalDeliveryTimeout {
		t.Fatal("acknowledgement only arrived through the delivery timeout", elapsed)
	}
}

func TestNativeExitClassification(t *testing.T) {
	f := newNativeFixture(t, nativeProber{})
	if err := f.remote.Attach(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	instance := f.server.Instance
	complete := service.Status{Stopped: true, Cleanup: "complete", ExitKnown: true, ExitCode: 3}
	f.outcome = host.Outcome{Instance: instance, State: "complete", Reason: "adapter lost"}
	if class, err := f.remote.classifyExit(instance, complete); err != nil || class.reason != ce.ReasonAdapterLost || class.pending {
		t.Fatal("clean exit 3 with completed cleanup is adapter loss", class, err)
	}
	f.outcome = host.Outcome{Instance: instance, State: "failed", Reason: "adapter lost"}
	if class, _ := f.remote.classifyExit(instance, service.Status{Stopped: true, Cleanup: "failed", ExitKnown: true, ExitCode: 1}); class.reason != "" {
		t.Fatal("exit 3 whose cleanup failed must count as a failure", class)
	}
	f.outcome = host.Outcome{Instance: instance, State: "complete", Reason: "failure"}
	if class, _ := f.remote.classifyExit(instance, service.Status{Stopped: true, Cleanup: "complete", ExitKnown: true, ExitCode: 3}); class.reason != "" {
		t.Fatal("exit 3 without the engine's adapter-lost reason must count", class)
	}
	if class, _ := f.remote.classifyExit(instance, service.Status{Stopped: true, Cleanup: "pending"}); !class.pending {
		t.Fatal("pending cleanup must be waited for, never guessed", class)
	}
	f.outcome = host.Outcome{Instance: instance, State: "complete", Reason: "lease-expired"}
	if class, _ := f.remote.classifyExit(instance, service.Status{Stopped: true, Cleanup: "complete", ExitKnown: true}); class.reason != "lease-expired" {
		t.Fatal("lease expiry is routing off, not a failure", class)
	}
	// A deliberate, verified clean stop (exit 0, cleanup complete, reason
	// "stop") is routing off, never a failure.
	f.outcome = host.Outcome{Instance: instance, State: "complete", Reason: "stop"}
	if class, _ := f.remote.classifyExit(instance, service.Status{Stopped: true, Cleanup: "complete", ExitKnown: true}); class.reason != exitStopped {
		t.Fatal("verified clean stop counted as a failure", class)
	}
	// Exit 0 whose cleanup failed, or that carries an error, is not clean.
	f.outcome = host.Outcome{Instance: instance, State: "failed", Reason: "stop", Error: "cleanup failed"}
	if class, _ := f.remote.classifyExit(instance, service.Status{Stopped: true, Cleanup: "failed", ExitKnown: true}); class.reason != "" {
		t.Fatal("stop with failed cleanup was treated as clean", class)
	}
}

func TestNativeAdapterLossReachesTheSnapshotAfterTheServiceStops(t *testing.T) {
	f := newNativeFixture(t, nativeProber{})
	ctx := context.Background()
	rev := testRevision(1)
	f.remote.Restore(&rev)
	if err := f.remote.Start(ctx, rev.Policy); err != nil {
		t.Fatal(err)
	}
	instance := f.server.Instance
	f.setService(
		service.Status{Stopped: true, Cleanup: "complete", ExitKnown: true, ExitCode: 3},
		host.Outcome{Instance: instance, State: "complete", Reason: "adapter lost"},
	)
	f.remote.dial = func(context.Context, localipc.Endpoint) (*localipc.Conn, error) {
		return nil, errors.New("service stopped")
	}
	f.remote.mu.Lock()
	rpc := f.remote.rpc
	f.remote.mu.Unlock()
	f.remote.disconnect(rpc, errors.New("engine connection closed"))
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if s := f.remote.Snapshot(); s.Status == "error" {
			if s.Reason != ce.ReasonAdapterLost || s.FailureID != instance {
				t.Fatalf("exit classified wrongly: %+v", s)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("snapshot never reported the stopped engine")
}

// Spec §2: every failed start counts toward the backoff and the latch, exactly
// once. A start the engine refuses while its instance keeps running comes back
// to Control as ce.StartRefused, with the attempt's number, and Control counts
// that result. The status shown meanwhile (the engine keeps reporting the
// error until the next start) carries no FailureID, so no status read can
// count it: on main every refusal carried the instance's identity, Control
// counted the first and took the rest for the failure it had already seen, and
// the Windows lifecycle run retried a refused start every 1.3 s for a minute.
func TestRefusedStartIsReturnedToControlNotPublishedAsAFailure(t *testing.T) {
	f := newNativeFixture(t, nativeProber{})
	f.runtime.refuseStart.Store(refusal{errors.New("native revision history cannot go backwards or change its hash")})
	ctx := context.Background()
	rev := testRevision(1)
	f.remote.Restore(&rev)
	for attempt := 1; attempt <= 3; attempt++ {
		err := f.remote.Start(ctx, rev.Policy)
		var refused *ce.StartRefused
		if !errors.As(err, &refused) || refused.Instance != f.server.Instance || !strings.Contains(refused.Error(), "cannot go backwards") {
			t.Fatalf("attempt %d: refusal not returned as a refused start: %v", attempt, err)
		}
		if refused.Attempt == 0 || (attempt > 1 && refused.Attempt <= uint64(attempt-1)) {
			t.Fatalf("attempt %d: refusal does not carry a growing attempt number: %+v", attempt, refused)
		}
		s := f.remote.Snapshot()
		if s.Status != "error" || s.Error == nil || *s.Error != "native revision history cannot go backwards or change its hash" {
			t.Fatalf("attempt %d: refusal not shown in the engine's words: %+v", attempt, s)
		}
		if s.FailureID != "" {
			t.Fatalf("attempt %d: a refusal was published as a countable failure: %+v", attempt, s)
		}
		for i := 0; i < 2; i++ {
			if err := f.remote.refresh(ctx); err != nil {
				t.Fatal(err)
			}
			if again := f.remote.Snapshot(); again.FailureID != "" {
				t.Fatalf("attempt %d: a status re-read minted a countable failure: %+v", attempt, again)
			}
		}
	}
	if f.runtime.starts.Load() != 3 {
		t.Fatal("engine saw", f.runtime.starts.Load(), "starts")
	}
	f.runtime.refuseStart.Store(refusal{})
	if err := f.remote.Start(ctx, rev.Policy); err != nil {
		t.Fatal("accepted start failed", err)
	}
	if s := f.remote.Snapshot(); s.Status != "on" || s.FailureID != "" {
		t.Fatalf("accepted start left a failure behind: %+v", s)
	}
}

// Control tells a kill switch's refusal from a failure by the engine's status,
// as soon as Start returns: the next status read is up to five seconds away.
func TestRefusedStartBringsTheKillSwitchWithIt(t *testing.T) {
	f := newNativeFixture(t, nativeProber{})
	f.runtime.refuseStart.Store(refusal{errors.New("WireGuard's kill switch blocks Net Switch")})
	f.runtime.firewall.Store(&platform.VPNFirewall{Blocked: true, SteppedOut: true, Blocker: "WireGuard"})
	rev := testRevision(1)
	f.remote.Restore(&rev)
	var refused *ce.StartRefused
	if err := f.remote.Start(context.Background(), rev.Policy); !errors.As(err, &refused) {
		t.Fatal("start was not refused", err)
	}
	if s := f.remote.Snapshot(); s.Status != "error" || s.FailureID != "" || s.VPNFirewall == nil || s.VPNFirewall.Blocker != "WireGuard" {
		t.Fatalf("the refusal doesn't name the kill switch: %+v", s)
	}
}

// Core counts the fifth refusal and shows the latch through Engine.Fail. That
// display must not mint a FailureID, or the next status read counts a sixth
// failure that never happened (the fake engine's Fail never minted one, which
// hid this). Five refusals through the real client: five countable results,
// then a shown latch with no identity.
func TestLatchDisplayAfterFiveRefusalsMintsNoSixthFailure(t *testing.T) {
	f := newNativeFixture(t, nativeProber{})
	f.runtime.refuseStart.Store(refusal{errors.New("native revision history cannot go backwards or change its hash")})
	ctx := context.Background()
	rev := testRevision(1)
	f.remote.Restore(&rev)
	counted := 0
	for attempt := 1; attempt <= 5; attempt++ {
		var refused *ce.StartRefused
		if err := f.remote.Start(ctx, rev.Policy); errors.As(err, &refused) {
			counted++ // what Core does with Start's result
		}
		if s := f.remote.Snapshot(); s.FailureID != "" {
			t.Fatalf("attempt %d published a countable failure: %+v", attempt, s)
		}
	}
	if counted != 5 {
		t.Fatal("refusals counted", counted)
	}
	f.remote.Fail(errors.New("Routing stopped after five failures in ten minutes. Turn routing on to retry."))
	s := f.remote.Snapshot()
	if s.Status != "error" || s.Error == nil || !strings.Contains(*s.Error, "five failures") {
		t.Fatalf("latch not shown: %+v", s)
	}
	if s.FailureID != "" {
		t.Fatalf("the latch display minted a countable failure (a sixth): %+v", s)
	}
	// The next poll shows the engine's own error again; still no identity.
	if err := f.remote.refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if again := f.remote.Snapshot(); again.Status != "error" || again.FailureID != "" {
		t.Fatalf("a poll after the latch minted a countable failure: %+v", again)
	}
}

// After a refusal the shown error is restartable once its backoff passes. If
// the instance then dies, Core must not be able to start a replacement before
// recovery has classified the death, or the death is never reported: the
// snapshot leaves the restartable states until the outcome is published, and
// that outcome is counted exactly once.
func TestDeathAfterRefusalIsClassifiedBeforeAnyRestart(t *testing.T) {
	f := newNativeFixture(t, nativeProber{})
	f.runtime.refuseStart.Store(refusal{errors.New("native revision history cannot go backwards or change its hash")})
	ctx := context.Background()
	rev := testRevision(1)
	f.remote.Restore(&rev)
	var refused *ce.StartRefused
	if err := f.remote.Start(ctx, rev.Policy); !errors.As(err, &refused) {
		t.Fatal("start was not refused", err)
	}
	instance := f.server.Instance
	// The instance dies; its service result is not published yet.
	f.setService(
		service.Status{Stopped: true, Cleanup: "pending"},
		host.Outcome{Instance: instance, State: "pending"},
	)
	f.remote.dial = func(context.Context, localipc.Endpoint) (*localipc.Conn, error) {
		return nil, errors.New("service stopped")
	}
	f.remote.mu.Lock()
	rpc := f.remote.rpc
	f.remote.mu.Unlock()
	f.remote.disconnect(rpc, errors.New("engine connection closed"))
	// The retry is due, but nothing is restartable until the death is classified.
	for i := 0; i < 10; i++ {
		if s := f.remote.Snapshot(); s.Status == "off" || s.Status == "error" {
			t.Fatalf("restartable state while the death was unclassified: %+v", s)
		}
		time.Sleep(20 * time.Millisecond)
	}
	f.setService(
		service.Status{Stopped: true, Cleanup: "complete", ExitKnown: true, ExitCode: 1},
		host.Outcome{Instance: instance, State: "complete", Reason: "failure"},
	)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if s := f.remote.Snapshot(); s.Status == "error" {
			if s.FailureID != instance || s.Reason != "" {
				t.Fatalf("death classified wrongly: %+v", s)
			}
			// One identity, stable across reads: counted once by Core.
			if again := f.remote.Snapshot(); again.FailureID != instance {
				t.Fatalf("identity changed between reads: %+v", again)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the death after the refusal was never reported")
}

// The stats poll reads the engine's status every five seconds, and a Control
// restart reattaches with hello. While a start is pending, the engine already
// reports the refusal as its status; neither a poll nor a reattach in that
// window may publish a countable failure (a FailureID): only Start's result
// counts, once.
func TestPollAndReattachDuringRefusedStartMintNoFailure(t *testing.T) {
	f := newNativeFixture(t, nativeProber{})
	f.runtime.refuseStart.Store(refusal{errors.New("native revision history cannot go backwards or change its hash")})
	f.runtime.refusing, f.runtime.gate = make(chan struct{}), make(chan struct{})
	refusing, gate := f.runtime.refusing, f.runtime.gate
	ctx := context.Background()
	rev := testRevision(1)
	f.remote.Restore(&rev)
	started := make(chan error, 1)
	go func() { started <- f.remote.Start(ctx, rev.Policy) }()
	<-refusing
	// What pollStats does, while the start is still pending.
	if err := f.remote.refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if polled := f.remote.Snapshot(); polled.FailureID != "" {
		t.Fatalf("poll during the pending start published a countable failure: %+v", polled)
	}
	close(gate)
	err := <-started
	var refused *ce.StartRefused
	if !errors.As(err, &refused) {
		t.Fatal("refused start not returned as a refused start", err)
	}
	final := f.remote.Snapshot()
	if final.Status != "error" || final.FailureID != "" {
		t.Fatalf("refusal published as a countable failure: %+v", final)
	}
	// What a restarted Control does: a fresh client attaching to the same
	// instance while it still reports the refusal. (An attach cannot overtake
	// a start in flight, by the protocol's mutation lock, so it lands here.)
	reattached := NewRemote(ctx, func(string) {})
	reattached.dial, reattached.queryService, reattached.outcome = f.remote.dial, f.remote.queryService, f.remote.outcome
	reattached.Restore(&rev)
	if err := reattached.Attach(ctx, false); err != nil {
		t.Fatal(err)
	}
	if s := reattached.Snapshot(); s.Status != "error" || s.FailureID != "" {
		t.Fatalf("reattach after the refusal published a countable failure: %+v", s)
	}
	// The new controller holds the lease now; its later polls mint nothing.
	if err := reattached.refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if again := reattached.Snapshot(); again.FailureID != "" {
		t.Fatalf("a later poll minted a countable failure: %+v", again)
	}
}

// Between fixing the attempt's session and sending the start, the session may
// go away. The request still goes out on the session it was fixed to, and its
// answer is published only if that session is still the attached one; nothing
// is attributed to whatever attached in between.
func TestReattachBetweenCaptureAndSendIsNotMisattributed(t *testing.T) {
	f := newNativeFixture(t, nativeProber{})
	f.runtime.refuseStart.Store(refusal{errors.New("native revision history cannot go backwards or change its hash")})
	ctx := context.Background()
	rev := testRevision(1)
	f.remote.Restore(&rev)
	var captured *RPC
	f.remote.beforeLoad = func() {
		f.remote.mu.Lock()
		captured = f.remote.rpc
		// The attached session is replaced by another instance's before the
		// start goes out.
		f.remote.rpc, f.remote.instance = nil, "another-instance"
		f.remote.mu.Unlock()
	}
	err := f.remote.Start(ctx, rev.Policy)
	var refused *ce.StartRefused
	if !errors.As(err, &refused) || refused.Instance != f.server.Instance {
		t.Fatal("the start did not reach the fixed session, or its refusal was not returned", err)
	}
	if captured == nil {
		t.Fatal("no session was fixed before the send")
	}
	s := f.remote.Snapshot()
	if s.Status == "error" || s.FailureID != "" {
		t.Fatalf("a refusal answered on the old session was published to the new attachment: %+v", s)
	}
	captured.Close()
}

func TestNativeCloseAppNotLineRespectsApplyPointAndQUICFlag(t *testing.T) {
	f := newNativeFixture(t, nativeProber{})
	ctx := context.Background()
	rev := testRevision(1)
	rev.Policy.AppLines = apps.Pins{{Path: `C:\Apps\Browser.exe`, LineID: "a1"}}
	f.remote.Restore(&rev)
	if err := f.remote.Start(ctx, rev.Policy); err != nil {
		t.Fatal(err)
	}
	browserPath := `C:\Apps\Browser.exe`
	browserID := engineAppIdentity(browserPath)
	otherPath := `C:\Apps\Other.exe`
	otherID := engineAppIdentity(otherPath)

	admit := func(proto string, srcPort, dstPort uint16, appID, path string) flowapi.Ticket {
		t.Helper()
		tuple := platform.Tuple{
			Source:      netip.AddrPortFrom(netip.MustParseAddr("198.18.0.2"), srcPort),
			Destination: netip.AddrPortFrom(netip.MustParseAddr("203.0.113.7"), dstPort),
		}
		tk, err := f.runtime.table.Begin(proto, tuple)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tk.Resolve(platform.Owner{AppID: appID, Path: path}); err != nil {
			t.Fatal(err)
		}
		return tk
	}

	oldOnCable := admit("tcp", 41001, 443, browserID, browserPath)
	quicOnCable := admit("udp", 41002, 443, browserID, browserPath)
	gameUDP := admit("udp", 41003, 3074, otherID, otherPath)
	defer oldOnCable.Close()
	defer quicOnCable.Close()
	defer gameUDP.Close()

	// Verify QUIC detection on nativeConnection (UDP:443 = QUIC, UDP:3074 & TCP:443 = not QUIC).
	conns, err := f.remote.Connections(ctx)
	if err != nil {
		t.Fatal(err)
	}
	quicCount, tcpCount, plainUDP := 0, 0, 0
	for _, c := range conns {
		switch {
		case c.TCP:
			tcpCount++
			if c.QUIC {
				t.Fatalf("TCP flow marked as QUIC: %+v", c)
			}
		case c.QUIC:
			quicCount++
		default:
			plainUDP++
		}
	}
	if tcpCount != 1 || quicCount != 1 || plainUDP != 1 {
		t.Fatalf("unexpected TCP/QUIC/UDP classification: tcp=%d quic=%d udp=%d (%+v)", tcpCount, quicCount, plainUDP, conns)
	}

	// Move Browser.exe from a1 (Cable) to b2 (Wi-Fi) and capture the apply point.
	next := testRevision(2)
	next.Policy.AppLines = apps.Pins{{Path: browserPath, LineID: "b2"}}
	ack, err := f.remote.Apply(ctx, next)
	if err != nil || ack.Point == 0 {
		t.Fatal(ack, err)
	}
	newOnWifi := admit("tcp", 41004, 443, browserID, browserPath)
	defer newOnWifi.Close()

	// Close Browser.exe flows not on b2 admitted before ack.Point.
	res, err := f.remote.CloseFlows(ctx, ce.CloseRequest{
		OperationID:        "move-browser",
		Instance:           f.server.Instance,
		App:                browserPath,
		NotLine:            "b2",
		StartedBeforePoint: ack.Point,
	})
	if err != nil || res.Closed != 2 || res.Failed != 0 {
		t.Fatalf("atomic App+NotLine close = (%+v, %v), want closed=2", res, err)
	}
	page, err := f.runtime.table.Page("")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range page.Flows {
		switch r.Source.Port() {
		case 41001, 41002:
			if !r.Closing {
				t.Fatalf("old off-line flow %d was not closed", r.Source.Port())
			}
		case 41003, 41004:
			if r.Closing {
				t.Fatalf("unrelated or new on-target flow %d was closed", r.Source.Port())
			}
		}
	}
}
