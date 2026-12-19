package control

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/apps"
	"github.com/kekawia/net-switch/internal/control/engine"
)

const downloader = `C:\Apps\Downloader.exe`

// download is an app with many connections over two lines that share them, as
// Net Switch sees it once a second.
type download struct {
	t      *testing.T
	c      *Core
	e      *fakeEngine
	clock  *fakeClock
	path   string
	flows  []*downloadFlow
	rx     map[string]float64 // by adapter
	closed []string           // what Net Switch closed
	// reopen is the line a closed connection opens again on, "" for none.
	reopen string
	opened int
}

type downloadFlow struct {
	id, line string
	rate     float64
	upRate   float64
	bytes    float64
	upBytes  float64
	start    time.Time
	udp      bool
	quic     bool
}

var adapterOf = map[string]string{"a1": "Ethernet", "b2": "Wi-Fi"}

func startDownload(t *testing.T, settings map[string]any) *download {
	t.Helper()
	initial := map[string]any{"lines": testLines(), "combine": true, "combineMode": "manual"}
	maps.Copy(initial, settings)
	c, e, clock, _ := testCore(t, initial)
	d := &download{t: t, c: c, e: e, clock: clock, path: downloader, rx: map[string]float64{}, reopen: "b2"}
	e.beforeClose = func(r engine.CloseRequest) error {
		for _, id := range r.ConnectionIDs {
			d.closed = append(d.closed, id)
			d.end(id)
		}
		return nil
	}
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	return d
}

func (d *download) open(line string, n int, rate float64) {
	for range n {
		d.opened++
		d.flows = append(d.flows, &downloadFlow{id: fmt.Sprintf("f%02d", d.opened), line: line, rate: rate, start: d.clock.Now()})
	}
}

// end closes a connection, and opens another when the app does that.
func (d *download) end(id string) {
	at := slices.IndexFunc(d.flows, func(f *downloadFlow) bool { return f.id == id })
	if at < 0 {
		d.t.Fatalf("closed %s, which isn't open", id)
	}
	rate := d.flows[at].rate
	d.flows = slices.Delete(d.flows, at, at+1)
	if d.reopen != "" {
		d.open(d.reopen, 1, rate)
	}
}

func (d *download) wait(seconds int) {
	d.t.Helper()
	for range seconds {
		d.clock.advance(1000)
		d.e.connections = nil
		for _, f := range d.flows {
			f.bytes += f.rate
			f.upBytes += f.upRate
			d.rx[adapterOf[f.line]] += f.rate
			v := engine.Connection{Connection: apps.Connection{ID: f.id, Start: f.start.Format(time.RFC3339Nano), Chains: []string{"line-" + f.line}, Download: f.bytes, Upload: f.upBytes}, Host: "192.0.2.80", TCP: !f.udp, QUIC: f.quic}
			v.Metadata.ProcessPath = d.path
			d.e.connections = append(d.e.connections, v)
		}
		d.c.HelperLine(fmt.Appendf(nil, `{"adapters":[{"alias":"Ethernet","rx":%.0f,"tx":0},{"alias":"Wi-Fi","rx":%.0f,"tx":0}]}`, d.rx["Ethernet"], d.rx["Wi-Fi"]))
		if err := d.c.Poll(context.Background()); err != nil {
			d.t.Fatal(err)
		}
	}
}

// wifi lets the Wi-Fi stick join its network or leave it. When it leaves, its
// connections end at once and the app opens them again on the cable. Windows
// still lists the stick's address and route then (measured for 15 seconds).
func (d *download) wifi(in bool) {
	d.t.Helper()
	status := "Disconnected"
	if in {
		status = "Up"
	}
	network := map[string]any{
		"readAt": float64(d.clock.Now().UnixMilli()),
		"adapters": []any{
			map[string]any{"alias": "Ethernet", "status": "Up", "gateway": "192.0.2.254", "ipv4s": []any{"192.0.2.1"}},
			map[string]any{"alias": "Wi-Fi", "status": status, "gateway": "192.0.2.253", "ipv4s": []any{"192.0.2.2"}},
		},
		"defaultRoutes": []any{map[string]any{"interfaceAddress": "192.0.2.1"}, map[string]any{"interfaceAddress": "192.0.2.2"}},
	}
	if err := d.c.ApplyNetwork(context.Background(), network, d.c.generation, d.c.networkIssued.Add(1)); err != nil {
		d.t.Fatal(err)
	}
	if in {
		return
	}
	reopen := d.reopen
	d.reopen = "a1"
	for _, f := range slices.Clone(d.flows) {
		if f.line == "b2" {
			d.end(f.id)
		}
	}
	d.reopen = reopen
}

func (d *download) up(line string) bool {
	d.c.mu.Lock()
	defer d.c.mu.Unlock()
	up := d.c.lanes[line].health.Up
	return up != nil && *up
}

func (d *download) on(line string) int {
	n := 0
	for _, f := range d.flows {
		if f.line == line {
			n++
		}
	}
	return n
}

// choose picks a line for the app, "" for Shared.
func (d *download) choose(line string) {
	d.t.Helper()
	body := map[string]any{"path": d.path, "line": nil}
	if line != "" {
		body["line"] = line
	}
	if _, err := d.c.Action(context.Background(), "POST", "/api/app-line", body); err != nil {
		d.t.Fatal(err)
	}
}

// wantClosed checks how many connections Net Switch closed, all of them opened
// after the first old ones.
func (d *download) wantClosed(n, old int) {
	d.t.Helper()
	if len(d.closed) != n {
		d.t.Fatalf("closed %v, want %d of them", d.closed, n)
	}
	for _, id := range d.closed {
		if id <= fmt.Sprintf("f%02d", old) {
			d.t.Fatalf("closed %s, which was open before the line dropped", id)
		}
	}
}

// The Wi-Fi stick drops during a download over both lines and comes back. All
// connections are on the cable then, so after it has worked for half a minute
// Net Switch closes a few, and they open again on the Wi-Fi. Those that were on
// the cable all along stay, though they have downloaded less.
func TestADownloadUsesALineAgainThatCameBack(t *testing.T) {
	d := startDownload(t, nil)
	d.open("a1", 8, 40_000)
	d.open("b2", 8, 160_000)
	d.wait(5)
	d.wifi(false)
	d.wait(2)
	if d.up("b2") || d.on("a1") != 16 {
		t.Fatalf("Wi-Fi up %v, %d on the cable", d.up("b2"), d.on("a1"))
	}
	d.wifi(true)
	d.wait(3)
	if !d.up("b2") {
		t.Fatal("Wi-Fi isn't back")
	}
	d.wait(25)
	d.wantClosed(0, 16) // it may drop again
	d.wait(12)
	d.wantClosed(4, 16)
	if d.on("a1") != 12 || d.on("b2") != 4 {
		t.Fatalf("%d on the cable and %d on the Wi-Fi", d.on("a1"), d.on("b2"))
	}
	d.wait(300) // the Wi-Fi has work now
	d.wantClosed(4, 16)
}

// A stick that drops again before half a minute is over starts that over, also
// when it stays away for long. The connections opened since its first drop may
// still be closed.
func TestALineThatKeepsDroppingIsWaitedFor(t *testing.T) {
	d := startDownload(t, nil)
	d.open("a1", 8, 80_000)
	d.open("b2", 8, 80_000)
	d.wait(5)
	for _, away := range []int{5, 300, 5} {
		d.wifi(false)
		d.wait(away)
		d.wifi(true)
		d.wait(5)
		d.open("b2", 1, 80_000)
		d.wait(15)
	}
	d.wantClosed(0, 16)
	d.wait(20)
	d.wantClosed(5, 16) // 18 on the cable, so 9 should go and half of them do
}

// After the app was on the Wi-Fi alone, choosing Shared lets it use the cable
// too, for the connections that are open already as well.
func TestChoosingSharedSpreadsARunningDownload(t *testing.T) {
	d := startDownload(t, nil)
	d.reopen = "a1"
	d.open("b2", 16, 80_000)
	d.choose("b2")
	d.wait(10)
	d.wantClosed(0, 0)
	d.choose("")
	d.wait(10)
	d.wantClosed(4, 0)
	if d.on("a1") != 4 {
		t.Fatalf("%d on the cable", d.on("a1"))
	}
	d.wait(120)
	d.wantClosed(4, 0)
}

// While the other line still has nothing to do, a few more go, three times at
// most: here the app keeps opening them on the same line.
func TestSpreadingStopsAfterThreeTimes(t *testing.T) {
	d := startDownload(t, nil)
	d.open("b2", 16, 80_000)
	d.choose("b2")
	d.wait(10)
	d.choose("")
	d.wait(300)
	d.wantClosed(12, 0)
}

// An app that doesn't open its connections again loses no more of them.
func TestSpreadingStopsForAnAppThatDoesNotReopen(t *testing.T) {
	d := startDownload(t, nil)
	d.open("b2", 16, 80_000)
	d.choose("b2")
	d.wait(10)
	d.reopen = ""
	d.choose("")
	d.wait(300)
	d.wantClosed(4, 0)
}

// Of the connections that may go, those that have downloaded the least do.
func TestSpreadingClosesTheYoungestParts(t *testing.T) {
	d := startDownload(t, nil)
	d.reopen = "a1"
	d.open("b2", 4, 80_000)
	d.choose("b2")
	d.wait(10)
	d.open("b2", 4, 80_000)
	d.wait(5)
	d.choose("")
	d.wait(10)
	if !slices.Equal(d.closed, []string{"f05", "f06"}) {
		t.Fatalf("closed %v, want the two that have the least", d.closed)
	}
}

func TestSpreadingLeavesOtherDownloadsAlone(t *testing.T) {
	// Each starts with 16 connections downloading over the Wi-Fi, of which 4
	// would go: the first case shows that.
	for name, tc := range map[string]struct {
		settings map[string]any
		before   func(d *download)
		want     int
	}{
		"nothing special": {before: func(d *download) { d.reopen = "a1" }, want: 4},
		"calls and games": {before: func(d *download) {
			for _, f := range d.flows {
				f.udp = true
			}
		}},
		"slow connections": {before: func(d *download) {
			for _, f := range d.flows {
				f.rate = 10_000
			}
		}},
		"one connection": {before: func(d *download) { d.flows = d.flows[:1]; d.flows[0].rate = 1_200_000 }},
		"another line that is busy": {before: func(d *download) { d.open("a1", 1, 500_000) }},
		"lines that don't share": {settings: map[string]any{"combine": false}, before: func(d *download) {
			for _, f := range d.flows {
				f.line = "a1" // the main line, where Shared apps go then
			}
		}},
		"an app held to a speed": {settings: map[string]any{"appLimits": []any{map[string]any{"path": downloader, "down": float64(1_000_000)}}}},
		"an app with a place on that line": {before: func(d *download) {
			if err := placesAction(d.t, d.c, map[string]any{"path": downloader, "site": "example.com", "line": "b2"}); err != nil {
				d.t.Fatal(err)
			}
		}},
		"Windows services": {before: func(d *download) { d.path = `C:\Windows\System32\svchost.exe` }},
	} {
		t.Run(name, func(t *testing.T) {
			d := startDownload(t, tc.settings)
			d.open("b2", 16, 80_000)
			if tc.before != nil {
				tc.before(d)
			}
			d.wait(10)
			d.choose("")
			d.wait(120)
			d.wantClosed(tc.want, 0)
		})
	}
}

// After a drop Net Switch acts by itself, so it is more careful: only apps that
// were using the line, and only downloads of some size.
func TestALineThatCameBackLeavesOtherDownloadsAlone(t *testing.T) {
	for name, tc := range map[string]struct{ cable, wifi int }{
		"an app that wasn't on the line": {16, 0},
		"three connections":              {2, 1},
	} {
		t.Run(name, func(t *testing.T) {
			d := startDownload(t, nil)
			d.open("a1", tc.cable, 400_000)
			d.open("b2", tc.wifi, 400_000)
			d.wait(5)
			d.wifi(false)
			d.wait(5)
			d.wifi(true)
			d.wait(200)
			if !d.up("b2") {
				t.Fatal("Wi-Fi isn't back")
			}
			d.wantClosed(0, 0)
		})
	}
	t.Run("an app that had stopped using the line", func(t *testing.T) {
		d := startDownload(t, nil)
		d.open("b2", 1, 80_000)
		d.wait(5)
		d.reopen = ""
		d.end("f01")
		d.open("a1", 16, 80_000)
		d.wait(20)
		d.wifi(false)
		d.wait(5)
		d.wifi(true)
		d.wait(200)
		d.wantClosed(0, 0)
	})
	t.Run("an app put on a line of its own", func(t *testing.T) {
		d := startDownload(t, nil)
		d.open("a1", 8, 80_000)
		d.open("b2", 8, 80_000)
		d.wait(5)
		d.wifi(false)
		d.wait(5)
		d.choose("a1")
		d.wifi(true)
		d.wait(200)
		d.wantClosed(0, 0)
	})
	t.Run("a line that isn't full", func(t *testing.T) {
		d := startDownload(t, nil)
		d.open("a1", 8, 80_000)
		d.open("b2", 8, 80_000)
		d.wait(5)
		d.c.usage.Peaks["a1"] = 10_000_000
		d.wifi(false)
		d.wait(5)
		d.wifi(true)
		d.wait(200)
		d.wantClosed(0, 0)
	})
}

// Explicitly choosing Shared spreads a multi-connection download even when it
// runs below half the line's stored peak speed, spreads QUIC (UDP:443) streams,
// and spreads active uploads; turning Combine on does the same for running apps.
func TestExplicitSharedSpreadsBelowHalfPeakQUICUploadsAndCombineOn(t *testing.T) {
	t.Run("medium download below half peak", func(t *testing.T) {
		d := startDownload(t, nil)
		d.reopen = "a1"
		d.open("b2", 4, 80_000) // 320 KB/s total on a 10 MB/s peak line
		d.c.usage.Peaks["a1"] = 10_000_000
		d.c.usage.Peaks["b2"] = 10_000_000
		d.choose("b2")
		d.wait(10)
		d.choose("")
		d.wait(10)
		d.wantClosed(1, 0)
		if d.on("a1") != 1 {
			t.Fatalf("expected 1 connection moved to cable, got %d", d.on("a1"))
		}
		// Once Cable has a real share (80 KB/s vs 240 KB/s on Wi-Fi), spreading
		// must stop instead of thrashing even though both are below Peaks/4.
		d.wait(120)
		d.wantClosed(1, 0)
	})
	t.Run("QUIC (UDP:443) streams", func(t *testing.T) {
		d := startDownload(t, nil)
		d.reopen = "a1"
		d.open("b2", 8, 80_000)
		for _, f := range d.flows {
			f.udp = true
			f.quic = true
		}
		d.choose("b2")
		d.wait(10)
		d.choose("")
		d.wait(10)
		d.wantClosed(2, 0)
		if d.on("a1") != 2 {
			t.Fatalf("expected 2 QUIC connections moved to cable, got %d", d.on("a1"))
		}
	})
	t.Run("active uploads", func(t *testing.T) {
		d := startDownload(t, nil)
		d.reopen = "a1"
		d.open("b2", 8, 0)
		for _, f := range d.flows {
			f.upRate = 50_000
		}
		d.choose("b2")
		d.wait(10)
		d.choose("")
		d.wait(10)
		d.wantClosed(2, 0)
		if d.on("a1") != 2 {
			t.Fatalf("expected 2 upload connections moved to cable, got %d", d.on("a1"))
		}
	})
	t.Run("turning Combine on", func(t *testing.T) {
		d := startDownload(t, map[string]any{"combine": false})
		d.reopen = "b2"
		d.open("a1", 8, 80_000)
		d.wait(10)
		d.wantClosed(0, 0)
		if _, err := d.c.Action(context.Background(), "POST", "/api/combine", map[string]any{"on": true}); err != nil {
			t.Fatal(err)
		}
		d.wait(10)
		d.wantClosed(2, 0)
		if d.on("b2") != 2 {
			t.Fatalf("expected 2 connections moved to wifi after turning Combine on, got %d", d.on("b2"))
		}
	})
}

// Turning routing off forgets which apps were waiting for a line.
func TestSpreadingForgetsWhenRoutingStops(t *testing.T) {
	d := startDownload(t, nil)
	d.open("b2", 16, 80_000)
	d.choose("b2")
	d.wait(10)
	d.choose("")
	if err := d.c.Routing(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	d.wait(1)
	if err := d.c.Routing(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	d.wait(60)
	d.wantClosed(0, 0)
}

// A brief drop on the cable while Wi-Fi is still down must not erase the
// download's pending spread back onto Wi-Fi.
func TestAnotherLinesDropDoesNotCancelSpreading(t *testing.T) {
	d := startDownload(t, nil)
	d.open("a1", 8, 40_000)
	d.open("b2", 8, 160_000)
	d.wait(5)
	d.wifi(false)
	d.wait(2)
	if d.up("b2") || d.on("a1") != 16 {
		t.Fatalf("Wi-Fi up %v, %d on the cable", d.up("b2"), d.on("a1"))
	}
	// Cable blips down (no internet) and comes back before Wi-Fi recovers.
	cableDown := true
	d.e.probe = func(r engine.ProbeRequest) engine.ProbeResult {
		if r.Line == "a1" && cableDown {
			return engine.ProbeResult{Outcome: engine.LineFailed}
		}
		return engine.ProbeResult{Outcome: engine.OK, Delay: ptr(float64(18))}
	}
	d.c.mu.Lock()
	d.c.lanes["a1"].health.Offline = true
	d.c.lanes["a1"].health.ProbePasses = 0
	d.c.mu.Unlock()
	d.wait(2)
	if d.up("a1") {
		t.Fatal("expected Cable to drop")
	}
	cableDown = false
	d.wait(12)
	if !d.up("a1") {
		t.Fatal("expected Cable to recover")
	}
	// Now Wi-Fi comes back: the download should still spread back onto Wi-Fi.
	d.wifi(true)
	d.wait(3)
	if !d.up("b2") {
		t.Fatal("Wi-Fi isn't back")
	}
	d.wait(37)
	d.wantClosed(4, 16)
	if d.on("a1") != 12 || d.on("b2") != 4 {
		t.Fatalf("%d on the cable and %d on the Wi-Fi", d.on("a1"), d.on("b2"))
	}
}

// If old connections finish naturally at the same rate closed ones reopen
// (leaving total open count equal to w.left), spreading must still recognise
// the newly opened connections and keep rebalancing until the free line fills.
func TestSpreadingContinuesWhenOldConnectionsFinishWhileNewOnesReopen(t *testing.T) {
	d := startDownload(t, nil)
	// First round closes 4 connections that reopen on the same line (so Wi-Fi
	// stays empty and a second round is needed), while 4 older connections finish.
	d.reopen = "b2"
	d.open("b2", 16, 80_000)
	d.choose("b2")
	d.wait(10)
	d.choose("")
	d.wait(10)
	d.wantClosed(4, 0) // round 1 closed 4 and reopened 4 -> 16 open (left=12)

	// Four older connections finish without reopening, bringing open count down
	// to 12 (equal to w.left), while the 4 newly reopened connections are present.
	d.reopen = ""
	for range 4 {
		d.end(d.flows[0].id)
	}
	if d.on("b2") != 12 {
		t.Fatalf("expected 12 open connections, got %d", d.on("b2"))
	}
	d.reopen = "a1"
	d.wait(30)
	if len(d.closed) <= 4 || d.on("a1") == 0 {
		t.Fatalf("spreading stopped prematurely when old flows finished: closed=%v on_cable=%d", d.closed, d.on("a1"))
	}
}
