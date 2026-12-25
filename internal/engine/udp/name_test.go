package udp

import (
	"context"
	"crypto/tls"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/engine/flows"
	"github.com/kekawia/net-switch/internal/engine/packet"
	"github.com/kekawia/net-switch/internal/engine/platform"
	"github.com/kekawia/net-switch/internal/engine/policy"
	"github.com/kekawia/net-switch/internal/engine/sniff"
	"github.com/kekawia/net-switch/internal/engine/testfake"
	"github.com/quic-go/quic-go"
)

// quicFlight returns a real QUIC client's first datagrams, up to the one that
// completes its ClientHello: quic-go with Go's post-quantum key share needs
// two, as browsers do.
func quicFlight(t *testing.T, name string, version quic.Version) [][]byte {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = quic.DialAddr(ctx, pc.LocalAddr().String(), &tls.Config{ServerName: name, NextProtos: []string{"h3"}}, &quic.Config{Versions: []quic.Version{version}})
	}()
	defer func() { cancel(); <-done }()
	var reader sniff.QUIC
	var flight [][]byte
	buf := make([]byte, 65536)
	for {
		_ = pc.SetReadDeadline(time.Now().Add(10 * time.Second))
		n, _, err := pc.ReadFromUDP(buf)
		if err != nil {
			t.Fatal(err)
		}
		flight = append(flight, append([]byte(nil), buf[:n]...))
		if got, status := reader.Add(buf[:n]); status != sniff.More {
			if status != sniff.Named || got != name {
				t.Fatalf("the flight reads %q %v", got, status)
			}
			return flight
		}
	}
}

// placesNAT runs a NAT over a real flow table: "game" is pinned to line A and
// sends callofduty.com to line B; "chrome" is pinned to A. Each source port's
// owner comes from apps.
type placesNAT struct {
	*NAT
	table *flows.Table
	lines chan string
	socks chan *socket
	mu    sync.Mutex
	apps  map[netip.AddrPort]string
}

func (p *placesNAT) owner(source netip.AddrPort) platform.Owner {
	p.mu.Lock()
	defer p.mu.Unlock()
	return platform.Owner{AppID: p.apps[source], Generation: "socket-" + source.String()}
}

func (p *placesNAT) TCP(context.Context, platform.Tuple) (platform.Owner, error) {
	return platform.Owner{}, nil
}

func (p *placesNAT) UDP(_ context.Context, source netip.AddrPort) (platform.Owner, error) {
	return p.owner(source), nil
}

func (p *placesNAT) Snapshot(_ context.Context, keys []netip.AddrPort) (map[netip.AddrPort]platform.Owner, error) {
	owners := map[netip.AddrPort]platform.Owner{}
	for _, k := range keys {
		owners[k] = p.owner(k)
	}
	return owners, nil
}

// tunnelNAT is a NAT on a system that knows where VPN tunnels lead.
type tunnelNAT struct {
	*placesNAT
	servers []netip.AddrPort
	asked   atomic.Int32
}

func (p *tunnelNAT) TunnelServer(to netip.AddrPort) bool {
	p.asked.Add(1)
	return slices.Contains(p.servers, to)
}

// A VPN that every app follows is off. Its own packets still go out, or it
// could never connect again, and nothing else does, whatever it looks like.
func TestAVPNsOwnPacketsGoOutNextToIt(t *testing.T) {
	server := netip.MustParseAddrPort("203.0.113.7:51820")
	server6 := netip.MustParseAddrPort("[2001:db8::7]:51820")
	other := netip.MustParseAddrPort("198.51.100.9:27015")
	p := &tunnelNAT{placesNAT: newPlacesNAT(t), servers: []netip.AddrPort{server, server6}}
	p.NAT.owners = p
	cfg := policy.Config{Lines: []platform.Line{{ID: "vpn", VPN: true}, {ID: "A"}}, Blocked: []string{"vpn"}}
	if _, err := p.table.Apply(policy.Revision{N: 2, Hash: policy.Hash(cfg), Config: cfg}); err != nil {
		t.Fatal(err)
	}
	message := func(kind byte, size int) []byte { b := make([]byte, size); b[0] = kind; b[4] = 0xab; return b }
	from := func(address string, port uint16) netip.AddrPort {
		return netip.AddrPortFrom(netip.MustParseAddr(address), port)
	}
	handshake, data := message(1, 148), message(4, 96)
	for i, test := range []struct {
		name string
		to   netip.AddrPort
		b    []byte
		out  bool
	}{
		{"its first message", server, handshake, true},
		{"a message of a running tunnel", server, data, true},
		{"over IPv6, which apps may not use now", server6, handshake, true},
		{"a game whose message starts the same way", other, data, false},
		{"another app's message to the same address", server, []byte("GET /"), false},
		{"a first message of another size", server, message(1, 147), false},
		{"three bytes", server, []byte{4, 0, 0}, false},
	} {
		source := from("198.18.0.1", uint16(50000+i))
		if test.to.Addr().Is6() {
			source = from("fdfe:dcba:9876::1", uint16(50000+i))
		}
		rejected := p.Rejected.Load()
		p.send(source, test.to, test.b)
		if !test.out {
			for deadline := time.Now().Add(2 * time.Second); p.Rejected.Load() == rejected; time.Sleep(time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatalf("%s wasn't refused", test.name)
				}
			}
			continue
		}
		if line := await(t, p.lines); line != "A" {
			t.Errorf("%s went over %s", test.name, line)
		}
		if w := await(t, await(t, p.socks).out); w.addr != test.to || string(w.b) != string(test.b) {
			t.Errorf("%s: sent %d bytes to %s", test.name, len(w.b), w.addr)
		}
	}
	if len(p.lines) != 0 {
		t.Fatalf("something else went out over %s", <-p.lines)
	}
	if got := p.asked.Load(); got != 4 {
		t.Errorf("asked the system %d times, want 4: only for messages that look like a tunnel's", got)
	}
}

func newPlacesNAT(t *testing.T) *placesNAT {
	t.Helper()
	table := flows.New(flows.Defaults(), nil)
	cfg := policy.Config{
		Lines:    []platform.Line{{ID: "A"}, {ID: "B"}},
		AppLines: map[string]string{"game": "A", "chrome": "A"},
		Places:   map[string][]policy.Place{"game": {{Name: "callofduty.com", Line: "B"}}},
	}
	if _, err := table.Apply(policy.Revision{N: 1, Hash: policy.Hash(cfg), Config: cfg}); err != nil {
		t.Fatal(err)
	}
	p := &placesNAT{table: table, lines: make(chan string, 16), socks: make(chan *socket, 16), apps: map[netip.AddrPort]string{}}
	d := testfake.Dialer{UDPFunc: func(_ context.Context, line string, _ bool) (platform.UDPConn, error) {
		s := newSocket()
		p.lines <- line
		p.socks <- s
		return s, nil
	}}
	p.NAT = New(context.Background(), nil, table, p, p, d, testfake.Output{Packets: make(chan []byte, 64)}, 9000)
	t.Cleanup(p.Close)
	return p
}

func (p *placesNAT) send(from, to netip.AddrPort, b []byte) {
	p.receive(from, to, 2*len(b)+28, func() ([]byte, []byte, bool) {
		return append([]byte(nil), b...), packet.UDP(from, to, b), false
	})
}

// open sends datagrams from one app port and returns the line its session
// took, after checking every datagram left on that line's socket in order.
func (p *placesNAT) open(t *testing.T, app string, from, to netip.AddrPort, datagrams [][]byte, gap time.Duration) (string, time.Duration) {
	t.Helper()
	p.mu.Lock()
	p.apps[from] = app
	p.mu.Unlock()
	start := time.Now()
	for i, d := range datagrams {
		if i > 0 {
			time.Sleep(gap)
		}
		p.send(from, to, d)
	}
	line := await(t, p.lines)
	took := time.Since(start)
	s := await(t, p.socks)
	for i, d := range datagrams {
		w := await(t, s.out)
		if w.addr != to || string(w.b) != string(d) {
			t.Fatalf("datagram %d left as %d bytes to %s", i, len(w.b), w.addr)
		}
	}
	p.Destroy(from, p.owner(from).Generation)
	return line, took
}

func TestQUICPlaceChoosesTheLine(t *testing.T) {
	p := newPlacesNAT(t)
	to := netip.MustParseAddrPort("203.0.113.7:443")
	for i, c := range []struct {
		version quic.Version
		app     string
		site    string
		line    string
	}{
		{quic.Version1, "game", "dl.callofduty.com", "B"},
		{quic.Version2, "game", "callofduty.com", "B"},
		{quic.Version1, "game", "cdn.example.net", "A"},
		{quic.Version1, "chrome", "dl.callofduty.com", "A"},
	} {
		from := netip.AddrPortFrom(local.Addr(), uint16(41000+i))
		// The second Initial arrives after the session started reading.
		if line, _ := p.open(t, c.app, from, to, quicFlight(t, c.site, c.version), 20*time.Millisecond); line != c.line {
			t.Fatalf("%s to %s over QUIC %v went on %s, want %s", c.app, c.site, c.version, line, c.line)
		}
	}
}

// Game traffic and DNS from an app with site places are not QUIC Initials, so
// they are decided on their first datagram, without waiting.
func TestOtherUDPIsNotHeld(t *testing.T) {
	p := newPlacesNAT(t)
	for i, first := range [][]byte{
		{0x17, 0x2a, 0, 0, 0, 1, 'p', 'i', 'n', 'g'},     // a game's own protocol
		{0xab, 0xcd, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0}, // a DNS query
		{0x40, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12},    // a QUIC short header
	} {
		from := netip.AddrPortFrom(local.Addr(), uint16(42000+i))
		line, took := p.open(t, "game", from, netip.MustParseAddrPort("203.0.113.9:3074"), [][]byte{first}, 0)
		if line != "A" || took > sniff.FirstMessageWait/2 {
			t.Fatalf("datagram %d went on %s after %v", i, line, took)
		}
	}
}

func TestQUICPlaceGivesUpOnAMissingInitial(t *testing.T) {
	p := newPlacesNAT(t)
	flight := quicFlight(t, "dl.callofduty.com", quic.Version1)
	from := netip.AddrPortFrom(local.Addr(), 43000)
	line, took := p.open(t, "game", from, netip.MustParseAddrPort("203.0.113.7:443"), flight[:1], 0)
	if line != "A" || took < sniff.FirstMessageWait-20*time.Millisecond || took > sniff.FirstMessageWait+time.Second {
		t.Fatalf("went on %s after %v", line, took)
	}
}

// 1,000 QUIC sessions to rotating addresses, two apps, half of them to the
// ruled site: every one the game opens to it takes line B and no other does.
func TestQUICPlaceHoldsAcrossRotatingAddresses(t *testing.T) {
	p := newPlacesNAT(t)
	flights := map[string][][]byte{
		"dl.callofduty.com": quicFlight(t, "dl.callofduty.com", quic.Version1),
		"cdn.example.net":   quicFlight(t, "cdn.example.net", quic.Version1),
	}
	random := rand.New(rand.NewPCG(7, 7))
	const sessions = 1000
	right := 0
	for i := range sessions {
		to := netip.AddrPortFrom(netip.AddrFrom4([4]byte{100, byte(64 + random.IntN(64)), byte(random.IntN(256)), byte(1 + random.IntN(254))}), 443)
		from := netip.AddrPortFrom(local.Addr(), uint16(20000+i))
		app, site := "game", "cdn.example.net"
		if i%4 == 3 {
			app = "chrome"
		}
		if i%2 == 0 {
			site = "dl.callofduty.com"
		}
		want := "A"
		if app == "game" && site == "dl.callofduty.com" {
			want = "B"
		}
		if line, _ := p.open(t, app, from, to, flights[site], 0); line == want {
			right++
		} else {
			t.Errorf("session %d: %s to %s went on %s", i, app, site, line)
		}
	}
	if right != sessions {
		t.Fatalf("%d of %d sessions took their line", right, sessions)
	}
	deadline := time.Now().Add(3 * time.Second)
	for p.table.Stats().UDP != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d UDP flows still held", p.table.Stats().UDP)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
