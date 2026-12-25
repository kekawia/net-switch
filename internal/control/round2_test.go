package control

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/apps"
	"github.com/kekawia/net-switch/internal/control/engine"
	js "github.com/kekawia/net-switch/internal/jsvalue"
)

func TestRepeatedRouteSnapshotDoesNotCountTwice(t *testing.T) {
	c, e, clock, _ := testCore(t, map[string]any{"lines": testLines()})
	c.sampleLinesLocked(e.Snapshot())
	c.routes = []map[string]any{{"interfaceAddress": "192.0.2.2"}}
	clock.advance(5000)
	c.routesAt = c.now()
	c.routesSequence = c.networkIssued.Add(1)
	c.sampleLinesLocked(e.Snapshot())
	for i := 0; i < 10; i++ {
		clock.advance(1000)
		c.sampleLinesLocked(e.Snapshot())
	}
	if h := c.lanes["a1"].health; h.RouteMisses != 1 || h.Up == nil || !*h.Up {
		t.Fatalf("repeated snapshot changed health: %+v", h)
	}
	c.routesAt = c.now()
	c.routesSequence = c.networkIssued.Add(1)
	c.sampleLinesLocked(e.Snapshot())
	clock.advance(1000)
	c.sampleLinesLocked(e.Snapshot())
	if h := c.lanes["a1"].health; *h.Up || h.Reason == nil || *h.Reason != "no default route" {
		t.Fatal(h)
	}
}

func TestNetworkSnapshotsOnlyMoveForward(t *testing.T) {
	c, _, clock, _ := testCore(t, map[string]any{"lines": testLines()})
	snapshot := func(at int64, metric float64) map[string]any {
		return map[string]any{"readAt": float64(at), "adapters": []any{map[string]any{"alias": "Ethernet", "status": "Up", "gateway": "192.0.2.254", "metric": metric}}, "defaultRoutes": []any{map[string]any{"interfaceAddress": "192.0.2.1"}}}
	}
	at := clock.Now().UnixMilli()
	for i, input := range []map[string]any{snapshot(at, 10), snapshot(at+1, 99), snapshot(at, 98)} {
		if err := c.ApplyNetwork(context.Background(), input, c.generation, []uint64{3, 2, 3}[i]); err != nil {
			t.Fatal(err)
		}
	}
	if c.adapters[0]["metric"] != float64(10) || c.routesAt != at {
		t.Fatal("stale snapshot replaced newer data")
	}
	if err := c.ApplyNetwork(context.Background(), snapshot(at-3600000, 11), c.generation, 4); err != nil {
		t.Fatal(err)
	}
	if c.adapters[0]["metric"] != float64(11) {
		t.Fatal("new snapshot not applied")
	}
}

func TestTestingEligibilityAndMissingRouteProbeFrequency(t *testing.T) {
	c, e, clock, _ := testCore(t, map[string]any{"lines": testLines()})
	c.sampleLinesLocked(e.Snapshot())
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	c.exhausted["b2"] = true
	if c.canTestLocked("b2", e.Snapshot()) || c.canTestLocked("not-started", e.Snapshot()) {
		t.Fatal("tested an exhausted or unbound line")
	}
	lane := c.lanes["a1"]
	lane.health.Up, lane.health.Reason = ptr(false), ptr("no default route")
	lane.probeAt = ptr(c.now())
	quick, full := 0, 0
	e.probe = func(r engine.ProbeRequest) engine.ProbeResult {
		if r.Quick {
			quick++
		} else {
			full++
		}
		return engine.ProbeResult{Outcome: engine.OK, Delay: ptr(21.0)}
	}
	for i := 0; i < 3; i++ {
		clock.advance(5000)
		c.scheduleProbes(context.Background(), nil)
	}
	if quick != 1 || full != 0 {
		t.Fatalf("missing route triggered aggressive checks: quick=%d full=%d", quick, full)
	}
}

// A busy line's traffic stands in for its checks. Its ping still gets a new
// quick reading every minute, and at the next check after a full one set it.
func TestBusyLineRefreshesItsPing(t *testing.T) {
	c, e, clock, _ := testCore(t, map[string]any{"lines": testLines()})
	c.sampleLinesLocked(e.Snapshot())
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	lane := c.lanes["a1"]
	probes := 0
	answer := engine.ProbeResult{Outcome: engine.LineFailed}
	e.probe = func(r engine.ProbeRequest) engine.ProbeResult {
		if r.Line != "a1" {
			return engine.ProbeResult{Outcome: engine.Unavailable}
		}
		if !r.Quick {
			t.Error("a busy line sent a full check")
		}
		probes++
		return answer
	}
	round := func(after time.Duration, wantProbes int, wantPing float64) {
		t.Helper()
		clock.advance(after.Milliseconds())
		flows := []engine.Connection{}
		for _, host := range []string{"one.example", "two.example"} {
			flows = append(flows, engine.Connection{Connection: apps.Connection{Chains: []string{"line-a1"}, Download: 1, Start: clock.Now().Format(time.RFC3339Nano)}, Host: host})
		}
		probes = 0
		c.scheduleProbes(context.Background(), flows)
		if probes != wantProbes {
			t.Fatalf("sent %d checks, want %d", probes, wantProbes)
		}
		if lane.delay == nil || *lane.delay != wantPing {
			t.Fatalf("ping %v, want %v", lane.delay, wantPing)
		}
		if lane.health.Up == nil || !*lane.health.Up || lane.health.ProbeFails != 0 {
			t.Fatal("a ping reading changed the line's health")
		}
	}

	// A full check took 8 s: its reading goes at the next check that answers.
	lane.delay, lane.pingedAt, lane.probeAt = ptr(7993.0), 0, nil
	round(0, 1, 7993)
	answer = engine.ProbeResult{Outcome: engine.OK, Delay: ptr(42.0)}
	round(15*time.Second, 1, 42)
	// A quick reading stays for a minute.
	answer.Delay = ptr(45.0)
	for range 3 {
		round(15*time.Second, 0, 42)
	}
	round(15*time.Second, 1, 45)
}

func TestReconnectOnlyExcludesUnknownAndWindowsServices(t *testing.T) {
	c, _, _, _ := testCore(t, nil)
	for _, exe := range []string{"node", "python", "pythonw", "java", "javaw", "cmd", "powershell", "pwsh", "wscript", "cscript", "dotnet"} {
		if c.describeLocked(`C:\Apps\`+exe+".exe", "")["reconnectable"] != true {
			t.Fatal(exe)
		}
	}
	for _, path := range []string{"", `C:\Windows\System32\svchost.exe`} {
		if c.describeLocked(path, "")["reconnectable"] != false {
			t.Fatal(path)
		}
	}
}

func TestJournalFailureCannotBlockLaneSwitch(t *testing.T) {
	c, e, _, files := testCore(t, map[string]any{"lines": testLines()})
	c.sampleLinesLocked(e.Snapshot())
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	files.fail = true
	c.lanes["a1"].health.Up = ptr(false)
	if err := c.ApplyPolicy(context.Background()); err != nil {
		t.Fatal(err)
	}
	if e.Snapshot().Policy.Lanes["a1"] != "b2" {
		t.Fatal("journal failure blocked failover")
	}
	if !strings.Contains(strings.Join(files.logs, "\n"), "CONTROL JOURNAL WRITE FAILED") {
		t.Fatal("missing journal diagnostic")
	}
}

func TestFailedApplyReusesRevisionWhileClosureWaits(t *testing.T) {
	c, e, _, files := testCore(t, map[string]any{"lines": testLines()})
	c.sampleLinesLocked(e.Snapshot())
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	c.exhausted["b2"], c.closePending["b2"] = true, true
	e.failure = errors.New("selector did not answer")
	if err := c.closeExhausted(context.Background(), nil, c.generation); err == nil {
		t.Fatal("missing injected failure")
	}
	number, writes := c.revision, len(files.writes)
	for i := 0; i < 5; i++ {
		_ = c.closeExhausted(context.Background(), nil, c.generation)
	}
	if c.revision != number || len(files.writes) != writes {
		t.Fatalf("unchanged pending apply rewrote journal: revision %d -> %d, writes %d -> %d", number, c.revision, writes, len(files.writes))
	}
	e.failure = nil
	if err := c.closeExhausted(context.Background(), nil, c.generation); err != nil {
		t.Fatal(err)
	}
	if e.Snapshot().AppliedRevision != number {
		t.Fatal("retry changed the original revision")
	}
}

func TestClosureFailuresBackOffWithoutBlockingOthersOrRewritingRevision(t *testing.T) {
	c, e, clock, files := testCore(t, map[string]any{"lines": testLines()})
	c.sampleLinesLocked(e.Snapshot())
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	c.applyMu.Lock()
	for _, id := range []string{"failed", "healthy"} {
		_ = c.saveIntent(closureIntent{ID: id, Purpose: "reconnect", Label: "Firefox", Revision: e.Snapshot().AppliedRevision,
			Request: engine.CloseRequest{OperationID: id, Instance: e.Snapshot().Instance, StartedBefore: clock.Now(), ConnectionIDs: []string{id}}})
	}
	c.applyMu.Unlock()
	attempts := 0
	e.beforeClose = func(r engine.CloseRequest) error {
		if r.OperationID == "failed" {
			attempts++
			return errors.New("lost answer")
		}
		return nil
	}
	if err := c.ReplayClosures(context.Background()); err == nil || !strings.Contains(err.Error(), "Reconnect Firefox") {
		t.Fatal(err)
	}
	pending, _ := c.pendingClosures()
	if len(pending) != 1 || pending[0].ID != "failed" || !reflect.DeepEqual(e.calls[len(e.calls)-1:], []string{"close:healthy"}) {
		t.Fatal("first failure blocked another intent")
	}
	writes, revision := len(files.writes), c.revision
	for i := 0; i < 19; i++ {
		clock.advance(100)
		_ = c.closeExhausted(context.Background(), nil, c.generation)
		_ = c.ReplayClosures(context.Background())
	}
	if attempts != 1 || c.revision != revision || len(files.writes) != writes {
		t.Fatalf("waiting retry wrote or ran again: attempts=%d revision=%d writes=%d", attempts, c.revision, len(files.writes))
	}
	clock.advance(100)
	_ = c.ReplayClosures(context.Background())
	if attempts != 2 {
		t.Fatal("retry did not resume")
	}
}

type contextEngine struct {
	engine.Engine
	seen []error // of each request's context as it arrived
}

func (e *contextEngine) Start(ctx context.Context, p engine.Policy) error {
	e.seen = append(e.seen, ctx.Err())
	return e.Engine.Start(ctx, p)
}
func (e *contextEngine) Stop(ctx context.Context) error {
	e.seen = append(e.seen, ctx.Err())
	return e.Engine.Stop(ctx)
}

func TestDroppedLifecycleRequestsUseServiceContext(t *testing.T) {
	c, e, _, _ := testCore(t, map[string]any{"lines": testLines()})
	checked := &contextEngine{Engine: e}
	c.op.Engine = checked
	quit := false
	h := &HTTP{Core: c, Port: 47821, Token: "test", Quit: func() { quit = true }}
	for _, step := range []struct{ route, body string }{{"routing", `{"on":true}`}, {"routing", `{"on":false}`}, {"routing", `{"on":true}`}, {"quit", `{}`}} {
		ctx, cancel := context.WithCancel(context.Background())
		request := httptest.NewRequest("POST", "http://127.0.0.1:47821/api/"+step.route, bytes.NewBufferString(step.body)).WithContext(ctx)
		request.Header.Set("X-Token", "test")
		cancel()
		recorder := httptest.NewRecorder()
		h.ServeHTTP(recorder, request)
		if recorder.Code != 200 {
			t.Fatalf("%s: %d %s", step.route, recorder.Code, recorder.Body.String())
		}
	}
	if !quit || e.Snapshot().Status != "off" || len(checked.seen) != 4 {
		t.Fatal("dropped lifecycle work")
	}
	for _, dropped := range checked.seen {
		if dropped != nil {
			t.Fatal("request context reached engine", dropped)
		}
	}
}

func TestWindowReportsTargetsActuallyUsed(t *testing.T) {
	c, _, _, _ := testCore(t, nil)
	want := []string{"1.1.1.1:443", "8.8.8.8:443", "9.9.9.9:443"}
	if got := js.Object(c.State()["settings"])["probeTargets"]; !reflect.DeepEqual(got, want) {
		t.Fatal(got)
	}
	c.values["probeTargets"], c.values["probeTargetsCustom"] = []any{"8.8.4.4:443"}, true
	if got := js.Object(c.State()["settings"])["probeTargets"]; fmt.Sprint(got) != "[8.8.4.4:443]" {
		t.Fatal(got)
	}
}
