package flows

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/engine/platform"
	"github.com/kekawia/net-switch/internal/engine/proxy"
)

func dialError(err error) error {
	return &net.OpError{Op: "dial", Net: "tcp4", Err: os.NewSyscallError("connectex", err)}
}

// fastWifi is a slow cable beside a nine times faster Wi-Fi, as Control's
// shares see a 30 Mbit/s cable and a 300 Mbit/s Wi-Fi.
func fastWifi(t *testing.T) (*Table, *time.Time) {
	t.Helper()
	now := time.Date(2027, 1, 1, 2, 0, 0, 0, time.UTC)
	return makeAutoTable(t, &now, true, map[string]uint64{"cable": 100_000, "wifi": 900_000}), &now
}

// deadPeers runs a torrent app on the Wi-Fi: three of its dials every two
// seconds time out. Every answered interval one of its peers does answer.
func deadPeers(tbl *Table, now *time.Time, d, answered time.Duration) {
	start := *now
	for i := 0; now.Sub(start) < d; i++ {
		*now = now.Add(500 * time.Millisecond)
		if i%4 != 3 {
			tbl.LineError("wifi", "torrents", dialError(context.DeadlineExceeded))
		}
		if answered > 0 && now.Sub(start)%answered == 0 {
			tbl.LineConnected("wifi", netip.MustParseAddr("203.0.113.7"), 60*time.Millisecond)
		}
	}
}

// openShared opens connections one after another; a dial on the Wi-Fi works.
func openShared(t *testing.T, tbl *Table, now *time.Time, port uint16, n int) map[string]int {
	t.Helper()
	got := map[string]int{}
	for i := range n {
		tk, line := admitFlow(t, tbl, "browser", port+uint16(i))
		*now = now.Add(60 * time.Millisecond)
		tbl.LineConnected(line, netip.MustParseAddr("1.1.1.1"), 60*time.Millisecond)
		tk.Established(netip.MustParseAddr("192.0.2.1"))
		got[line]++
		*now = now.Add(540 * time.Millisecond)
	}
	return got
}

// A torrent app's dead peers took every new connection off a working Wi-Fi:
// Auto left 300 Mbit/s unused and filled the 30 Mbit/s cable (2027-01-01).
func TestAutoBalanceDeadPeersDoNotHideAWorkingLine(t *testing.T) {
	for _, answered := range []time.Duration{2 * time.Second, 8 * time.Second, 30 * time.Second} {
		tbl, now := fastWifi(t)
		deadPeers(tbl, now, 2*time.Minute, answered)
		if got := openShared(t, tbl, now, 47000, 25); got["wifi"] < 20 {
			t.Errorf("a peer answering every %v: %v, want the fast Wi-Fi to carry nearly all", answered, got)
		}
	}
}

// Even when no peer answers at all, the Wi-Fi gets a connection to prove
// itself on, and then carries its share again.
func TestAutoBalanceLineProvesItselfAfterOnlyDeadPeers(t *testing.T) {
	tbl, now := fastWifi(t)
	deadPeers(tbl, now, 10*time.Minute, 0)
	if got := tbl.AutoBalanceStats()["wifi"].Faults; got > balanceUnansweredLimit {
		t.Fatalf("unanswered dials count %v, limit %v", got, balanceUnansweredLimit)
	}
	if got := openShared(t, tbl, now, 47100, 25); got["wifi"] < 15 {
		t.Fatalf("the Wi-Fi never got to prove itself: %v", got)
	}
}

// A line that really died sets nothing up, so its timeouts still count.
func TestAutoBalanceTimeoutsOnADeadLineStillCount(t *testing.T) {
	now := time.Date(2027, 1, 1, 2, 0, 0, 0, time.UTC)
	tbl := makeAutoTable(t, &now, true, map[string]uint64{"cable": 500_000, "wifi": 500_000})
	tbl.LineConnected("wifi", netip.MustParseAddr("1.1.1.1"), 30*time.Millisecond)
	now = now.Add(balanceUnansweredWindow + time.Second) // dials made after it died time out
	for range 3 {
		tbl.LineError("wifi", "torrents", dialError(context.DeadlineExceeded))
	}
	got := map[string]int{}
	for i := range 6 {
		_, line := admitFlow(t, tbl, "browser", uint16(47200+i))
		got[line]++
	}
	if got["cable"] != 6 {
		t.Fatalf("new connections went to a dead Wi-Fi: %v", got)
	}
}

func TestAutoBalanceLostLineCountsAtOnce(t *testing.T) {
	now := time.Date(2027, 1, 1, 2, 0, 0, 0, time.UTC)
	tbl := makeAutoTable(t, &now, true, map[string]uint64{"cable": 500_000, "wifi": 500_000})
	tbl.LineConnected("wifi", netip.MustParseAddr("1.1.1.1"), 30*time.Millisecond)
	now = now.Add(100 * time.Millisecond)
	tbl.LineError("wifi", "torrents", dialError(errnoUnreachable[1]))
	if got := tbl.AutoBalanceStats()["wifi"].Faults; got != 1 {
		t.Fatalf("a lost line right after a setup counts %v, want 1", got)
	}
}

// equalLines are two lines of the same speed. A line that looks a little worse
// than the other then gets nothing, so each of these failed with only the limit.
func equalLines(t *testing.T) (*Table, *time.Time) {
	t.Helper()
	now := time.Date(2027, 1, 2, 2, 0, 0, 0, time.UTC)
	return makeAutoTable(t, &now, true, map[string]uint64{"cable": 500_000, "wifi": 500_000}), &now
}

// A torrent app that has found its peers sets up nothing new, but downloads.
func TestAutoBalanceDataShowsThatALineWorks(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
	}{{"timeout", context.DeadlineExceeded}, {"unreachable", errnoUnreachable[0]}} {
		tbl, now := equalLines(t)
		peer, _ := admitFlow(t, tbl, "pinned", 46000) // on the Wi-Fi
		peer.Established(netip.MustParseAddr("192.0.2.2"))
		download := func(tbl *Table) {
			peer.Add(100, 50_000)
			tbl.LineError("wifi", "torrents", dialError(c.err))
		}
		for range 120 {
			*now = now.Add(500 * time.Millisecond)
			download(tbl)
		}
		got := map[string]int{}
		for i := range 24 {
			tk, line := admitFlow(t, tbl, "browser", uint16(46100+i))
			tbl.LineConnected(line, netip.MustParseAddr("1.1.1.1"), 60*time.Millisecond)
			tk.Established(netip.MustParseAddr("192.0.2.1"))
			got[line]++
			*now = now.Add(500 * time.Millisecond)
			download(tbl)
		}
		if got["wifi"] < 8 {
			t.Errorf("%s: a working Wi-Fi got %v", c.name, got)
		}
	}
}

// Without any traffic, Control's own check of the line is what shows it works.
func TestAutoBalanceCheckShowsThatALineWorks(t *testing.T) {
	tbl, now := equalLines(t)
	deadPeers(tbl, now, time.Minute, 0)
	tbl.LineProved("wifi")
	deadPeers(tbl, now, 5*time.Second, 0)
	if got := openShared(t, tbl, now, 46200, 24); got["wifi"] < 8 {
		t.Fatalf("a Wi-Fi that passed its check got %v", got)
	}
}

// Ten minutes of pages, eight connections each, beside a torrent app on Shared
// whose peers are all dead. With only the limit, the first line that answered
// after a pause got everything: nine pages in ten came over one line.
func TestAutoBalancePagesUseBothLinesBesideDeadPeers(t *testing.T) {
	tbl, now := equalLines(t)
	type dial struct {
		tk   *ticket
		line string
		due  time.Time
	}
	var waiting []dial
	port, page, left, onWifi := uint16(20000), 0, 0, 0
	next, oneLine, checked := now.Add(20*time.Second), 0, *now
	for end := now.Add(10 * time.Minute); now.Before(end); *now = now.Add(20 * time.Millisecond) {
		kept := waiting[:0]
		for _, d := range waiting {
			if now.Before(d.due) {
				kept = append(kept, d)
				continue
			}
			tbl.LineError(d.line, "torrents", dialError(context.DeadlineExceeded))
			d.tk.Close()
		}
		if waiting = kept; len(waiting) < 5 {
			port++
			tk, line := admitFlow(t, tbl, "torrents", port)
			waiting = append(waiting, dial{tk, line, now.Add(10*time.Second + time.Duration(port%7)*time.Millisecond)})
		}
		if now.Sub(checked) >= 15*time.Second { // as Control does on quiet lines
			checked = *now
			tbl.LineProved("cable")
			tbl.LineProved("wifi")
		}
		if now.Before(next) {
			continue
		}
		port++
		tk, line := admitFlow(t, tbl, "browser", port)
		tbl.LineConnected(line, netip.MustParseAddr("1.1.1.1"), 60*time.Millisecond)
		tk.Close()
		if line == "wifi" {
			onWifi++
		}
		if left++; left < 8 {
			next = now.Add(120 * time.Millisecond)
			continue
		}
		if onWifi == 0 || onWifi == 8 {
			oneLine++
		}
		page++
		left, onWifi = 0, 0
		next = now.Add(5*time.Second + time.Duration(page*7%35)*time.Second)
	}
	if oneLine*3 > page {
		t.Fatalf("%d of %d pages came over one line", oneLine, page)
	}
	t.Logf("%d of %d pages came over one line", oneLine, page)
}

// A router that has run out of room for connections, which torrents can do,
// keeps the old ones going and opens no new one, whoever asks.
func TestAutoBalanceLeavesALineThatOpensNothingNew(t *testing.T) {
	tbl, now := equalLines(t)
	peer, _ := admitFlow(t, tbl, "pinned", 46300)
	peer.Established(netip.MustParseAddr("192.0.2.2"))
	fail := func(app string) { tbl.LineError("wifi", app, dialError(context.DeadlineExceeded)) }
	for range 20 {
		*now = now.Add(500 * time.Millisecond)
		peer.Add(100, 50_000)
		fail("torrents")
	}
	fail("browser")
	got := map[string]int{}
	for i := range 12 {
		*now = now.Add(500 * time.Millisecond)
		peer.Add(100, 50_000)
		fail("torrents")
		tk, line := admitFlow(t, tbl, "browser", uint16(46400+i))
		tk.Established(netip.MustParseAddr("192.0.2.1"))
		got[line]++
	}
	if got["wifi"] > 1 {
		t.Fatalf("new connections went to a line that opens none: %v", got)
	}
}

// A modem's own page and the provider's DNS answer on a line without internet.
func TestAutoBalanceOnlyTheInternetProvesALine(t *testing.T) {
	tbl, now := equalLines(t)
	dns, err := tbl.Begin("udp", platform.Tuple{Source: netip.MustParseAddrPort("198.18.0.1:46500"), Destination: netip.MustParseAddrPort("8.8.8.8:53")})
	if err != nil {
		t.Fatal(err)
	}
	if d, err := dns.Resolve(platform.Owner{AppID: "pinned"}); err != nil || d.Line != "wifi" {
		t.Fatalf("%+v, %v", d, err)
	}
	for range 20 {
		*now = now.Add(time.Second)
		dns.Add(40, 200)
		tbl.LineConnected("wifi", netip.MustParseAddr("192.168.100.1"), 3*time.Millisecond)
		tbl.LineError("wifi", "browser", dialError(context.DeadlineExceeded))
	}
	if got := tbl.AutoBalanceStats()["wifi"].Faults; got < 4 {
		t.Fatalf("a dead line whose modem answers counts %v", got)
	}
	for at, want := range map[string]bool{
		"1.1.1.1:443": true, "[2606:4700::1111]:443": true, "8.8.8.8:53": false,
		"192.168.100.1:80": false, "[fe80::1]:80": false, "[::ffff:10.0.0.1]:80": false,
	} {
		if got := fromInternet(netip.MustParseAddrPort(at)); got != want {
			t.Errorf("%s from the internet: %v", at, got)
		}
	}
}

// "Unreachable" comes at once, so data from before the line was lost is no proof.
func TestAutoBalanceOldDataDoesNotExcuseUnreachable(t *testing.T) {
	tbl, now := equalLines(t)
	peer, _ := admitFlow(t, tbl, "pinned", 46600)
	peer.Established(netip.MustParseAddr("192.0.2.2"))
	tbl.AutoBalanceStats()
	*now = now.Add(time.Second)
	peer.Add(100, 50_000)
	tbl.AutoBalanceStats()
	*now = now.Add(4 * time.Second)
	tbl.LineError("wifi", "browser", dialError(context.DeadlineExceeded)) // may be the server
	if got := tbl.AutoBalanceStats()["wifi"].Faults; got <= 0 || got > balanceOneAppLimit {
		t.Fatalf("a timeout while data arrived counts %v, want a little", got)
	}
	tbl.LineError("wifi", "browser", dialError(errnoUnreachable[1]))
	if got := tbl.AutoBalanceStats()["wifi"].Faults; got < 1 {
		t.Fatalf("a lost line counts %v", got)
	}
}

func TestClassifyDialFault(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
		want dialFault
	}{
		{"deadline", dialError(context.DeadlineExceeded), faultTimeout},
		{"system timeout", dialError(errnoTimeout[0]), faultTimeout},
		{"refused", dialError(errnoRefused[0]), faultNone},
		{"host unreachable", dialError(errnoUnreachable[0]), faultUnreachable},
		{"network unreachable", dialError(errnoUnreachable[1]), faultUnreachable},
		{"no default route", errors.New(`line "wifi" has no usable default on its own interface`), faultLine},
		{"silent proxy", &proxy.Error{Kind: proxy.KindUnreachable, Cause: context.DeadlineExceeded}, faultLine},
	} {
		if got := classifyDialFault(c.err); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}
