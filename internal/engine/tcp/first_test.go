package tcp

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/netip"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/engine/flows"
	"github.com/kekawia/net-switch/internal/engine/platform"
	"github.com/kekawia/net-switch/internal/engine/policy"
	"github.com/kekawia/net-switch/internal/engine/sniff"
	"github.com/kekawia/net-switch/internal/engine/testfake"
)

// placesTable is a real flow table: "game" is pinned to line A and sends
// callofduty.com and every site under it to line B.
func placesTable(t *testing.T, blockB bool) *flows.Table {
	t.Helper()
	ctrl := flows.New(flows.Defaults(), nil)
	cfg := policy.Config{
		Lines:    []platform.Line{{ID: "A"}, {ID: "B"}},
		AppLines: map[string]string{"game": "A"},
		Places:   map[string][]policy.Place{"game": {{Name: "callofduty.com", Line: "B"}}},
	}
	if blockB {
		cfg.Blocked = []string{"B"}
	}
	if _, err := ctrl.Apply(policy.Revision{N: 1, Hash: policy.Hash(cfg), Config: cfg}); err != nil {
		t.Fatal(err)
	}
	return ctrl
}

type dialed struct {
	line   string
	remote *testfake.Conn
	at     time.Time
}

func recordingDialer(dials chan<- dialed, err error) testfake.Dialer {
	return testfake.Dialer{TCPFunc: func(_ context.Context, line string, _ netip.AddrPort) (platform.TCPConn, error) {
		if err != nil {
			dials <- dialed{line: line, at: time.Now()}
			return nil, err
		}
		a, b := testfake.Pair()
		dials <- dialed{line, b, time.Now()}
		return a, nil
	}}
}

func nextDial(t *testing.T, dials <-chan dialed) dialed {
	t.Helper()
	select {
	case d := <-dials:
		return d
	case <-time.After(3 * time.Second):
		t.Fatal("no dial")
		return dialed{}
	}
}

func owner(app string) *testfake.Owners { return &testfake.Owners{Value: platform.Owner{AppID: app}} }

func waitNoFlows(t *testing.T, ctrl *flows.Table) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for ctrl.Stats().Flows != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d flows still held", ctrl.Stats().Flows)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestSitePlaceChoosesTheLineFromTheHostLine(t *testing.T) {
	ctrl := placesTable(t, false)
	dials := make(chan dialed, 4)
	_, dial := harnessOwners(t, ctrl, recordingDialer(dials, nil), owner("game"), nil)
	up := map[string]uint64{}
	for _, c := range []struct{ host, line string }{{"dl.callofduty.com", "B"}, {"store.example", "A"}, {"callofduty.com", "B"}} {
		app, err := dial()
		if err != nil {
			t.Fatal(err)
		}
		request := "GET /file.bin HTTP/1.1\r\nHost: " + c.host + "\r\nAccept: */*\r\n\r\n"
		if _, err := app.Write([]byte(request)); err != nil {
			t.Fatal(err)
		}
		d := nextDial(t, dials)
		if d.line != c.line {
			t.Fatalf("%s: dialed on %s, want %s", c.host, d.line, c.line)
		}
		got := make([]byte, len(request))
		if _, err := io.ReadFull(d.remote, got); err != nil || string(got) != request {
			t.Fatalf("%s: the far end got %q %v", c.host, got, err)
		}
		up[c.line] += uint64(len(request))
		if _, err := d.remote.Write([]byte("HTTP/1.1 204 No Content\r\n\r\n")); err != nil {
			t.Fatal(err)
		}
		answer := make([]byte, 27)
		if _, err := io.ReadFull(app, answer); err != nil {
			t.Fatalf("%s: answer %q %v", c.host, answer, err)
		}
		app.Close()
		d.remote.Close()
	}
	totals := ctrl.Totals()
	for line, bytes := range up {
		if totals.Lines[line].Up < bytes {
			t.Fatalf("line %s counted %d bytes up, sent %d", line, totals.Lines[line].Up, bytes)
		}
	}
}

func TestSitePlaceReadsATLSClientHello(t *testing.T) {
	ctrl := placesTable(t, false)
	dials := make(chan dialed, 1)
	_, dial := harnessOwners(t, ctrl, recordingDialer(dials, nil), owner("game"), nil)
	app, err := dial()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = tls.Client(app, &tls.Config{ServerName: "cdn.dl.callofduty.com", InsecureSkipVerify: true}).HandshakeContext(ctx)
	}()
	d := nextDial(t, dials)
	defer d.remote.Close()
	if d.line != "B" {
		t.Fatalf("dialed on %s", d.line)
	}
	head := make([]byte, 5)
	if _, err := io.ReadFull(d.remote, head); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, int(head[3])<<8|int(head[4]))
	if _, err := io.ReadFull(d.remote, body); err != nil {
		t.Fatal(err)
	}
	if name, status := sniff.Stream(append(head, body...)); status != sniff.Named || name != "cdn.dl.callofduty.com" {
		t.Fatalf("the far end's ClientHello reads %q %v", name, status)
	}
}

func TestSitePlaceWaitsBrieflyWhenTheServerSpeaksFirst(t *testing.T) {
	ctrl := placesTable(t, false)
	dials := make(chan dialed, 1)
	_, dial := harnessOwners(t, ctrl, recordingDialer(dials, nil), owner("game"), nil)
	start := time.Now()
	app, err := dial()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	d := nextDial(t, dials)
	defer d.remote.Close()
	if waited := d.at.Sub(start); d.line != "A" || waited < FirstMessageWait-20*time.Millisecond || waited > FirstMessageWait+time.Second {
		t.Fatalf("dialed on %s after %v", d.line, waited)
	}
	banner := "SSH-2.0-OpenSSH_9.6\r\n"
	if _, err := d.remote.Write([]byte(banner)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(banner))
	if _, err := io.ReadFull(app, got); err != nil || string(got) != banner {
		t.Fatalf("app read %q %v", got, err)
	}
}

// Apps without site places keep today's order: the far end is dialed before
// the app's handshake completes, so a refused dial refuses the handshake.
func TestOtherAppsStillDialBeforeTheHandshake(t *testing.T) {
	ctrl := placesTable(t, false)
	entered := make(chan string, 1)
	release := make(chan struct{})
	d := testfake.Dialer{TCPFunc: func(ctx context.Context, line string, _ netip.AddrPort) (platform.TCPConn, error) {
		entered <- line
		select {
		case <-release:
			return nil, errors.New("dial failed")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}}
	_, dial := harnessOwners(t, ctrl, d, owner("chrome"), nil)
	done := make(chan error, 1)
	go func() {
		app, err := dial()
		if app != nil {
			app.Close()
		}
		done <- err
	}()
	select {
	case line := <-entered:
		if line != "A" {
			t.Fatalf("dialed on %s", line)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("dial was not reached")
	}
	select {
	case <-done:
		t.Fatal("handshake finished before dial")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	if err := <-done; err == nil {
		t.Fatal("dial failure accepted")
	}
	waitNoFlows(t, ctrl)
}

// A ruled connection refused after its handshake (a blocked line, a failed
// dial) is reset by the endpoint and releases its flow.
func TestRefusedSitePlaceConnectionIsReset(t *testing.T) {
	for _, c := range []struct {
		label   string
		blockB  bool
		dialErr error
	}{
		{"blocked line", true, nil},
		{"failed dial", false, errors.New("unreachable")},
	} {
		t.Run(c.label, func(t *testing.T) {
			ctrl := placesTable(t, c.blockB)
			dials := make(chan dialed, 1)
			_, dial := harnessOwners(t, ctrl, recordingDialer(dials, c.dialErr), owner("game"), nil)
			app, err := dial()
			if err != nil {
				t.Fatal(err)
			}
			defer app.Close()
			if _, err := app.Write([]byte("GET / HTTP/1.1\r\nHost: dl.callofduty.com\r\n\r\n")); err != nil {
				t.Fatal(err)
			}
			_ = app.SetReadDeadline(time.Now().Add(3 * time.Second))
			if n, err := app.Read(make([]byte, 16)); err == nil || errors.Is(err, context.DeadlineExceeded) || n != 0 {
				t.Fatalf("read %d %v, want a reset", n, err)
			}
			if c.dialErr != nil {
				if d := nextDial(t, dials); d.line != "B" {
					t.Fatalf("dialed on %s", d.line)
				}
			} else if len(dials) != 0 {
				t.Fatal("dialed a blocked line")
			}
			waitNoFlows(t, ctrl)
		})
	}
}

func TestSitePlaceAppLeavingBeforeItsFirstMessage(t *testing.T) {
	ctrl := placesTable(t, false)
	dials := make(chan dialed, 1)
	_, dial := harnessOwners(t, ctrl, recordingDialer(dials, nil), owner("game"), nil)
	app, err := dial()
	if err != nil {
		t.Fatal(err)
	}
	app.Close()
	// Its FIN ends the read early; the line is chosen without a name and the
	// half-closed connection goes on as any other.
	d := nextDial(t, dials)
	if d.line != "A" {
		t.Fatalf("dialed on %s", d.line)
	}
	if b, err := io.ReadAll(d.remote); err != nil || len(b) != 0 {
		t.Fatalf("far end read %q %v", b, err)
	}
	d.remote.Close()
	waitNoFlows(t, ctrl)
}
