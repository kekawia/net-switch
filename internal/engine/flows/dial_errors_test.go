package flows

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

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
			tbl.LineError("wifi", dialError(context.DeadlineExceeded))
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
		tbl.LineError("wifi", dialError(context.DeadlineExceeded))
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
	tbl.LineError("wifi", dialError(errnoUnreachable[1]))
	if got := tbl.AutoBalanceStats()["wifi"].Faults; got != 1 {
		t.Fatalf("a lost line right after a setup counts %v, want 1", got)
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
