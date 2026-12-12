//go:build linux

package linux

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A UDP sock_diag dump is not a snapshot. The kernel sends it in parts and
// resumes each part by position: the hash slot (keyed by local port) and how
// many sockets of that slot it already passed (udp_diag_dump in
// net/ipv4/udp_diag.c). When a socket the dump already passed closes before
// the next part, every later socket of its slot moves up one place, the next
// live one is never listed, and nothing marks the dump as interrupted.
//
// Linux acceptance lost one held UDP session that way on 2026-12-11: a dump
// left a live socket out, and the engine took the gap for a closed socket.
// This test makes the kernel skip a live socket on purpose, then checks that
// the engine's listing, which confirms a gap with a second dump, finds it.
func TestUDPDumpSkipIsCaughtByASecondDump(t *testing.T) {
	if os.Getenv("NETSWITCH_ISOLATED_NETNS") == "1" {
		kernelLoopback(t) // a fresh network namespace starts with loopback down
	}
	const ports = 300
	type socket struct {
		fd   int
		port uint16
	}
	sockets := map[uint64]socket{}
	t.Cleanup(func() {
		for _, s := range sockets {
			unix.Close(s.fd)
		}
	})
	open := func(addr [4]byte, port uint16) (uint16, error) {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return 0, err
		}
		if err := unix.Bind(fd, &unix.SockaddrInet4{Addr: addr, Port: int(port)}); err != nil {
			unix.Close(fd)
			return 0, err
		}
		bound, err := unix.Getsockname(fd)
		if err != nil {
			unix.Close(fd)
			return 0, err
		}
		cookie, err := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_COOKIE)
		if err != nil {
			unix.Close(fd)
			return 0, err
		}
		p := uint16(bound.(*unix.SockaddrInet4).Port)
		sockets[cookie] = socket{fd: fd, port: p}
		return p, nil
	}
	// Three sockets per port on different loopback addresses share one hash
	// slot, so the end of a dump part can fall inside a slot.
	for range ports {
		port, err := open([4]byte{127, 0, 0, 1}, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, last := range []byte{2, 3} {
			if _, err := open([4]byte{127, 0, 0, last}, port); err != nil && !errors.Is(err, unix.EADDRINUSE) {
				t.Fatal(err)
			}
		}
	}

	for attempt := 1; attempt <= 20; attempt++ {
		// At the end of a part, close a socket of the same port the dump
		// already listed, while another socket of that port is still to come.
		closed, listed, err := dumpClosingAtAPartEnd(func(last socketRow, listed map[uint64]bool) uint64 {
			mine, ok := sockets[last.cookie]
			if !ok {
				return 0
			}
			var passed uint64
			waiting := false
			for cookie, s := range sockets {
				if s.port != mine.port || cookie == last.cookie {
					continue
				}
				if listed[cookie] {
					passed = cookie
				} else {
					waiting = true
				}
			}
			if passed == 0 || !waiting {
				return 0
			}
			unix.Close(sockets[passed].fd)
			delete(sockets, passed)
			return passed
		})
		if err != nil {
			t.Fatal(err)
		}
		if closed == 0 {
			continue
		}
		var hidden []uint64
		for cookie := range sockets {
			if !listed[cookie] {
				hidden = append(hidden, cookie)
			}
		}
		if len(hidden) == 0 {
			continue
		}
		t.Logf("attempt %d: one passed socket closed between dump parts and the dump left out %d live socket(s)", attempt, len(hidden))

		// Feed the engine's listing a first dump that leaves out the same
		// live socket, as the kernel just did; the confirming dump is real.
		keys := make([]netip.AddrPort, 0, len(sockets))
		for _, s := range sockets {
			local, err := unix.Getsockname(s.fd)
			if err != nil {
				t.Fatal(err)
			}
			addr := local.(*unix.SockaddrInet4)
			keys = append(keys, netip.AddrPortFrom(netip.AddrFrom4(addr.Addr), uint16(addr.Port)))
		}
		dumps := 0
		withGap := func(ctx context.Context, family, protocol int, local netip.AddrPort) ([]socketRow, error) {
			rows, err := diagDump(ctx, family, protocol, local)
			if family == unix.AF_INET {
				dumps++
				if dumps == 1 {
					kept := rows[:0]
					for _, r := range rows {
						if r.cookie != hidden[0] {
							kept = append(kept, r)
						}
					}
					rows = kept
				}
			}
			return rows, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		byPort, gaps, recovered, err := udpRowsByPort(ctx, keys, withGap)
		if err != nil {
			t.Fatal(err)
		}
		if dumps != 2 || gaps != 1 || recovered != 1 {
			t.Fatalf("listing took %d IPv4 dumps, found %d gaps and recovered %d sockets, want 2 dumps recovering the 1 the first left out", dumps, gaps, recovered)
		}
		for _, k := range keys {
			if n := len(udpCandidates(byPort[k.Port()], k)); n != 1 {
				t.Fatalf("live socket %s has %d entries in the confirmed listing, want 1", k, n)
			}
		}
		return
	}
	t.Skip("this kernel never left a live socket out when a passed socket of its slot closed between dump parts")
}

func TestUDPRowsByPortConfirmsOnlyKeysWithoutASocket(t *testing.T) {
	a := netip.MustParseAddrPort("10.0.0.2:40000")
	b := netip.MustParseAddrPort("10.0.0.2:40001")
	row := func(k netip.AddrPort, cookie uint64) socketRow {
		return socketRow{family: unix.AF_INET, protocol: unix.IPPROTO_UDP, local: k, cookie: cookie}
	}
	type result struct {
		dumps              []int
		gaps, recovered    int
		candidatesA, candB int
		err                error
	}
	run := func(keys []netip.AddrPort, answers ...[]socketRow) result {
		var r result
		ipv4 := 0
		dump := func(_ context.Context, family, protocol int, _ netip.AddrPort) ([]socketRow, error) {
			r.dumps = append(r.dumps, family)
			if protocol != unix.IPPROTO_UDP {
				t.Fatalf("dump asked for protocol %d", protocol)
			}
			if family != unix.AF_INET {
				return nil, nil
			}
			ipv4++
			if ipv4 > len(answers) {
				return nil, errors.New("dump failed")
			}
			return answers[ipv4-1], nil
		}
		byPort, gaps, recovered, err := udpRowsByPort(context.Background(), keys, dump)
		r.gaps, r.recovered, r.err = gaps, recovered, err
		r.candidatesA, r.candB = len(udpCandidates(byPort[a.Port()], a)), len(udpCandidates(byPort[b.Port()], b))
		return r
	}
	both := []netip.AddrPort{a, b}

	if r := run(both, []socketRow{row(a, 1), row(b, 2)}); len(r.dumps) != 2 || r.gaps != 0 || r.candidatesA != 1 || r.candB != 1 || r.err != nil {
		t.Fatalf("every key listed: %+v, want one dump per family and no gap", r)
	}
	if r := run(both, []socketRow{row(a, 1)}, []socketRow{row(a, 1), row(b, 2)}); len(r.dumps) != 4 || r.gaps != 1 || r.recovered != 1 || r.candidatesA != 1 || r.candB != 1 || r.err != nil {
		t.Fatalf("first dump skipped b: %+v, want a second dump that lists b once and a once", r)
	}
	if r := run(both, []socketRow{row(a, 1)}, []socketRow{row(a, 1)}); r.gaps != 1 || r.recovered != 0 || r.candB != 0 || r.err != nil {
		t.Fatalf("b closed: %+v, want b still missing after both dumps", r)
	}
	if r := run(both, []socketRow{row(a, 1)}); r.err == nil {
		t.Fatalf("failed confirming dump: %+v, want its error", r)
	}
	v6 := netip.MustParseAddrPort("[fd00::2]:40002")
	if r := run([]netip.AddrPort{v6}, nil); len(r.dumps) != 2 || r.dumps[0] != unix.AF_INET6 || r.dumps[1] != unix.AF_INET6 {
		t.Fatalf("IPv6-only key without a socket: dumps %v, want two IPv6 dumps and no IPv4 one", r.dumps)
	}
}

// dumpClosingAtAPartEnd runs one IPv4 UDP sock_diag dump, part by part. It
// peeks each part before taking it: with a tiny receive buffer the kernel
// builds the next part only once this one is taken, so a socket closed by
// atPartEnd is already gone when the dump resumes. atPartEnd runs at the end
// of each part until it returns the cookie it closed.
func dumpClosingAtAPartEnd(atPartEnd func(last socketRow, listed map[uint64]bool) uint64) (closed uint64, listed map[uint64]bool, err error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return 0, nil, err
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 1); err != nil {
		return 0, nil, err
	}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 5}); err != nil {
		return 0, nil, err
	}
	var req [72]byte
	binary.NativeEndian.PutUint32(req[0:4], uint32(len(req)))
	binary.NativeEndian.PutUint16(req[4:6], 20)
	binary.NativeEndian.PutUint16(req[6:8], uint16(unix.NLM_F_REQUEST|unix.NLM_F_DUMP))
	binary.NativeEndian.PutUint32(req[8:12], 1)
	req[16] = unix.AF_INET
	req[17] = unix.IPPROTO_UDP
	binary.NativeEndian.PutUint32(req[20:24], ^uint32(0))
	for i := 64; i < 72; i++ {
		req[i] = 255
	}
	if err := unix.Sendto(fd, req[:], 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return 0, nil, err
	}
	listed = map[uint64]bool{}
	buf := make([]byte, 8192)
	for {
		n, _, flags, _, err := unix.Recvmsg(fd, buf, nil, unix.MSG_PEEK)
		if err != nil {
			return 0, nil, err
		}
		if flags&unix.MSG_TRUNC != 0 {
			return 0, nil, unix.ENOBUFS
		}
		messages, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return 0, nil, err
		}
		done := false
		var last socketRow
		for _, m := range messages {
			switch m.Header.Type {
			case unix.NLMSG_DONE:
				done = true
			case unix.NLMSG_ERROR:
				return 0, nil, errors.New("sock_diag dump failed")
			case 20:
				r, err := parseDiag(m.Data)
				if err != nil {
					return 0, nil, err
				}
				listed[r.cookie] = true
				last = r
			}
		}
		if !done && closed == 0 && last.cookie != 0 {
			closed = atPartEnd(last, listed)
		}
		if _, _, _, _, err := unix.Recvmsg(fd, buf, nil, 0); err != nil {
			return 0, nil, err
		}
		if done {
			return closed, listed, nil
		}
	}
}
