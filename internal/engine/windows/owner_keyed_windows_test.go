//go:build windows

package winengine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/engine/platform"
	"golang.org/x/sys/windows"
)

// keyedFixture answers table reads with one row (pid tablePID for tuple) and
// keyed reads with keyed(), counting both.
func keyedFixture(tuple platform.Tuple, tablePID uint32, keyed func() (uint32, error)) (*Owners, *atomic.Int64, *atomic.Int64) {
	o := NewOwners()
	var tableReads, keyedReads atomic.Int64
	o.readTCP = func(_ context.Context, family uint32, _ *[]uint64) ([]byte, error) {
		tableReads.Add(1)
		if family == windows.AF_INET6 {
			return []byte{0, 0, 0, 0}, nil
		}
		return tcp4Table(tablePID, tuple), nil
	}
	o.readKeyed = func(platform.Tuple) (uint32, error) {
		keyedReads.Add(1)
		return keyed()
	}
	o.identify = func(pid uint32) (platform.Owner, error) { return platform.Owner{PID: pid, Path: "app.exe"}, nil }
	return o, &tableReads, &keyedReads
}

func lookupPID(t *testing.T, o *Owners, tuple platform.Tuple) uint32 {
	t.Helper()
	owner, err := o.TCP(context.Background(), tuple)
	if err != nil {
		t.Fatal(err)
	}
	return owner.PID
}

// The keyed read answers alone only after keyedProbation answers matched the
// table read; until then the table answers every lookup.
func TestKeyedOwnerProbationThenAlone(t *testing.T) {
	o, tableReads, _ := keyedFixture(holdTuple, 1234, func() (uint32, error) { return 1234, nil })
	for i := range keyedProbation {
		before := tableReads.Load()
		if pid := lookupPID(t, o, holdTuple); pid != 1234 {
			t.Fatalf("probation lookup %d: pid %d", i, pid)
		}
		if tableReads.Load() == before && i == 0 {
			t.Fatal("the first lookup did not read the table")
		}
		// The 5 ms snapshot may serve a burst; spacing keeps every probation
		// lookup on a read of its own.
		time.Sleep(6 * time.Millisecond)
	}
	if stats := o.Stats(); stats.TCPKeyedAgreed != keyedProbation || stats.TCPKeyed != 0 || stats.TCPKeyedOff {
		t.Fatalf("after probation: %+v", stats)
	}
	before := tableReads.Load()
	for range 50 {
		if pid := lookupPID(t, o, holdTuple); pid != 1234 {
			t.Fatalf("keyed lookup: pid %d", pid)
		}
	}
	if tableReads.Load() != before {
		t.Fatalf("trusted keyed lookups still read the table: %d reads", tableReads.Load()-before)
	}
	if stats := o.Stats(); stats.TCPKeyed != 50 || stats.Count != keyedProbation+50 {
		t.Fatalf("keyed counters: %+v", stats)
	}
}

// One disagreement turns the keyed read off for good; the table's owner wins.
func TestKeyedOwnerDisagreementTurnsItOff(t *testing.T) {
	o, _, keyedReads := keyedFixture(holdTuple, 1234, func() (uint32, error) { return 999, nil })
	if pid := lookupPID(t, o, holdTuple); pid != 1234 {
		t.Fatalf("disagreeing keyed read decided the owner: pid %d", pid)
	}
	stats := o.Stats()
	if !stats.TCPKeyedOff || stats.TCPKeyedAgreed != 0 || len(stats.Failures) != 1 || stats.Failures[0].Kind != "tcp-keyed-off" {
		t.Fatalf("after a disagreement: %+v", stats)
	}
	reads := keyedReads.Load()
	for range 20 {
		if pid := lookupPID(t, o, holdTuple); pid != 1234 {
			t.Fatalf("pid %d", pid)
		}
	}
	if keyedReads.Load() != reads {
		t.Fatal("the keyed read ran after it was turned off")
	}
}

// A failing keyed read (a changed layout is refused with a size error) turns
// it off; a miss only falls back to the table.
func TestKeyedOwnerErrorsAndMisses(t *testing.T) {
	o, _, _ := keyedFixture(holdTuple, 1234, func() (uint32, error) { return 0, windows.ERROR_INSUFFICIENT_BUFFER })
	if pid := lookupPID(t, o, holdTuple); pid != 1234 || !o.Stats().TCPKeyedOff {
		t.Fatalf("keyed error: pid %d, %+v", pid, o.Stats())
	}
	o, _, _ = keyedFixture(holdTuple, 1234, func() (uint32, error) { return 0, errOwnerMissing })
	for range 3 {
		if pid := lookupPID(t, o, holdTuple); pid != 1234 {
			t.Fatalf("keyed miss: pid %d", pid)
		}
	}
	if stats := o.Stats(); stats.TCPKeyedOff || stats.TCPKeyedMisses != 3 || stats.TCPKeyedAgreed != 0 {
		t.Fatalf("keyed misses: %+v", stats)
	}
	// A tuple the key cannot carry never reaches the keyed read.
	zoned := platform.Tuple{Source: netip.MustParseAddrPort("[fe80::1%5]:40000"), Destination: netip.MustParseAddrPort("[fe80::2%5]:443")}
	if keyable(zoned) || !keyable(holdTuple) {
		t.Fatal("keyable")
	}
}

// On the real OS: the keyed read returns this process for its own IPv4, IPv6
// and dual-stack (mapped) connections, from both ends, and nothing for a
// 4-tuple no connection has. A full lookup ends up keyed after probation.
func TestKeyedOwnerNative(t *testing.T) {
	hosted(t)
	pid := uint32(os.Getpid())
	for _, network := range []string{"tcp4", "tcp6"} {
		t.Run(network, func(t *testing.T) {
			address := "127.0.0.1:0"
			if network == "tcp6" {
				address = "[::1]:0"
			}
			listener, err := net.Listen(network, address)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			client, err := net.Dial(network, listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			peer, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			local, remote := client.LocalAddr().(*net.TCPAddr).AddrPort(), client.RemoteAddr().(*net.TCPAddr).AddrPort()
			for _, tuple := range []platform.Tuple{{Source: local, Destination: remote}, {Source: remote, Destination: local}} {
				if got, err := nativeKeyedTCP(tuple); err != nil || got != pid {
					t.Fatalf("keyed read of %v: pid %d, %v", tuple, got, err)
				}
			}
			missing := platform.Tuple{Source: local, Destination: netip.AddrPortFrom(remote.Addr(), remote.Port()+1)}
			if got, err := nativeKeyedTCP(missing); !errors.Is(err, errOwnerMissing) {
				t.Fatalf("keyed read of a missing connection: pid %d, %v", got, err)
			}
			owners := NewOwners()
			for range keyedProbation + 4 {
				owner, err := owners.TCP(context.Background(), platform.Tuple{Source: local, Destination: remote})
				if err != nil || owner.PID != pid {
					t.Fatalf("lookup: %+v %v", owner, err)
				}
				time.Sleep(6 * time.Millisecond)
			}
			if stats := owners.Stats(); stats.TCPKeyedOff || stats.TCPKeyedAgreed != keyedProbation || stats.TCPKeyed != 4 {
				t.Fatalf("native keyed counters: agreed %d keyed %d off %v failures %+v", stats.TCPKeyedAgreed, stats.TCPKeyed, stats.TCPKeyedOff, stats.Failures)
			}
		})
	}
	t.Run("mapped", func(t *testing.T) {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		socket, err := windows.Socket(windows.AF_INET6, windows.SOCK_STREAM, windows.IPPROTO_TCP)
		if err != nil {
			t.Fatal(err)
		}
		defer windows.Closesocket(socket)
		if err := windows.SetsockoptInt(socket, windows.IPPROTO_IPV6, windows.IPV6_V6ONLY, 0); err != nil {
			t.Fatal(err)
		}
		if err := windows.Connect(socket, &windows.SockaddrInet6{Addr: netip.MustParseAddr("::ffff:127.0.0.1").As16(), Port: listener.Addr().(*net.TCPAddr).Port}); err != nil {
			t.Fatal(err)
		}
		peer, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer peer.Close()
		tuple := platform.Tuple{Source: peer.RemoteAddr().(*net.TCPAddr).AddrPort(), Destination: peer.LocalAddr().(*net.TCPAddr).AddrPort()}
		if got, err := nativeKeyedTCP(tuple); err != nil || got != pid {
			t.Fatalf("keyed read of a mapped connection %v: pid %d, %v", tuple, got, err)
		}
	})
	// The SYN the engine sees comes from a socket still in SYN_SENT. Hold one
	// the way TestOwnerConnectionsClassKeepsSynSent does: a refused loopback
	// connect retransmits for about two seconds on some Windows builds, and a
	// TEST-NET peer never answers. Where loopback refuses at once the row can
	// vanish between the table read and the keyed read (race run of PR #184),
	// so a keyed miss counts only if the table still holds that SYN_SENT row.
	synSentRow := func(target netip.AddrPort) *tcpTableRow {
		for _, row := range tcpTableRows(t, windows.AF_INET, tcpOwnerPIDConnections) {
			if row.peer.Addr().Unmap() == target.Addr().Unmap() && row.peer.Port() == target.Port() && row.state == 3 {
				return &row
			}
		}
		return nil
	}
	t.Run("SYN_SENT", func(t *testing.T) {
		closed, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		refused := closed.Addr().(*net.TCPAddr).AddrPort()
		closed.Close()
		for _, target := range []netip.AddrPort{refused, netip.MustParseAddrPort("192.0.2.1:9")} {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			done := make(chan struct{})
			go func() {
				defer close(done)
				if conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", target.String()); err == nil {
					conn.Close()
				}
			}()
			var found *tcpTableRow
			var keyedErr error
			for deadline := time.Now().Add(1500 * time.Millisecond); found == nil && time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
				row := synSentRow(target)
				if row == nil {
					continue
				}
				got, err := nativeKeyedTCP(platform.Tuple{Source: row.local, Destination: row.peer})
				if err == nil && got == pid {
					found = row
					break
				}
				if still := synSentRow(target); still != nil && *still == *row {
					keyedErr = fmt.Errorf("keyed read of SYN_SENT %+v: pid %d, %v", *row, got, err)
					break
				}
			}
			cancel()
			<-done
			if keyedErr != nil {
				t.Fatal(keyedErr)
			}
			if found == nil {
				t.Logf("no SYN_SENT row held through %s", target)
				continue
			}
			t.Logf("keyed read found SYN_SENT %+v", *found)
			return
		}
		t.Fatal("no SYN_SENT socket could be held")
	})
}
