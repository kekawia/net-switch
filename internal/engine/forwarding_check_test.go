package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/engine/flows"
	"github.com/kekawia/net-switch/internal/engine/packet"
	"github.com/kekawia/net-switch/internal/engine/platform"
	"github.com/kekawia/net-switch/internal/engine/policy"
	"github.com/kekawia/net-switch/internal/engine/testfake"
)

type healthRoutes struct {
	testfake.Routes
	checkDelivery func(context.Context)
}

func (*healthRoutes) ForwardingIndex() int { return 9 }
func (r *healthRoutes) CheckDelivery(ctx context.Context) {
	if r.checkDelivery != nil {
		r.checkDelivery(ctx)
	}
}

// The delivery check runs before capture, gets its answer on both addresses,
// and never becomes an app's connection.
func TestDeliveryCheckIsAnsweredBeforeCapture(t *testing.T) {
	tun := testfake.NewTun()
	routes := &healthRoutes{}
	segment := func(source, target netip.AddrPort, seq, ack uint32, flags byte, data ...byte) []byte {
		b := append(make([]byte, 20), data...)
		binary.BigEndian.PutUint16(b, source.Port())
		binary.BigEndian.PutUint16(b[2:], target.Port())
		binary.BigEndian.PutUint32(b[4:], seq)
		binary.BigEndian.PutUint32(b[8:], ack)
		b[12], b[13] = 5<<4, flags
		binary.BigEndian.PutUint16(b[14:], 65535)
		binary.BigEndian.PutUint16(b[16:], ^packet.Sum(b, packet.Pseudo(source.Addr(), target.Addr(), 6, len(b))))
		return packet.IP(source.Addr(), target.Addr(), 6, b)
	}
	checked := false
	routes.checkDelivery = func(context.Context) {
		checked = true
		if slices.Contains(routes.Calls, "capture") {
			t.Error("the check ran with apps' traffic already captured")
		}
		for source, target := range map[netip.AddrPort]netip.AddrPort{
			netip.MustParseAddrPort("198.18.0.1:32768"):          platform.DeliveryCheckIPv4,
			netip.MustParseAddrPort("[fdfe:dcba:9876::1]:32768"): platform.DeliveryCheckIPv6,
		} {
			ip := map[bool]int{false: 20, true: 40}[source.Addr().Is6()]
			tun.In <- segment(source, target, 100, 0, 0x02)
			for answered := false; !answered; {
				select {
				case got := <-tun.Out:
					tcp := got[ip:]
					seq := binary.BigEndian.Uint32(tcp[4:])
					switch data := tcp[int(tcp[12]>>4)*4:]; {
					case tcp[13]&0x12 == 0x12:
						tun.In <- segment(source, target, 101, seq+1, 0x18, 1)
					case len(data) != 0:
						if answered = true; len(data) != platform.DeliveryAnswer {
							t.Errorf("%s answered %d bytes", target, len(data))
						}
					}
				case <-time.After(2 * time.Second):
					t.Errorf("%s did not answer", target)
					return
				}
			}
		}
	}
	e := New(context.Background(), Dependencies{OpenTun: func(context.Context) (platform.TunDevice, error) { return tun, nil }, Routes: routes, Dialer: testfake.Dialer{}, Owners: &testfake.Owners{}, HealthKey: make([]byte, 32)}, flows.Defaults(), nil)
	defer e.Stop(context.Background())
	config := policy.Config{Lines: []platform.Line{{ID: "down"}}}
	if _, err := e.Start(context.Background(), policy.Revision{N: 1, Hash: policy.Hash(config), Config: config}); err != nil {
		t.Fatal(err)
	}
	if snap := e.Table.Stats(); !checked || snap.Flows != 0 || snap.Admitted != 0 {
		t.Fatalf("checked=%t, and as an app's connection: %+v", checked, snap)
	}
}

func TestPrivateForwardingChallengeUsesNetstackAndBothPumps(t *testing.T) {
	tun := testfake.NewTun()
	key := bytes.Repeat([]byte{42}, 32)
	e := New(context.Background(), Dependencies{OpenTun: func(context.Context) (platform.TunDevice, error) { return tun, nil }, Routes: &healthRoutes{}, Dialer: testfake.Dialer{}, Owners: &testfake.Owners{}, HealthKey: key}, flows.Defaults(), nil)
	defer e.Stop(context.Background())
	config := policy.Config{Lines: []platform.Line{{ID: "down"}}}
	if _, err := e.Start(context.Background(), policy.Revision{N: 1, Hash: policy.Hash(config), Config: config}); err != nil {
		t.Fatal(err)
	}
	index, port := e.ForwardingCheck()
	if index != 9 || port == 0 {
		t.Fatal(index, port)
	}
	source := netip.MustParseAddrPort("198.18.0.1:32768")
	target := netip.AddrPortFrom(netip.MustParseAddr("198.18.0.2"), port)
	// A reachable endpoint without the private key must not qualify as health.
	tun.In <- packet.UDP(source, target, make([]byte, 40))
	want := append(append([]byte(nil), key...), []byte("nonce123")...)
	tun.In <- packet.UDP(source, target, want)
	select {
	case got := <-tun.Out:
		if len(got) != 68 || !bytes.Equal(got[28:], want) {
			t.Fatalf("wrong private echo: %x", got)
		}
	case <-time.After(time.Second):
		t.Fatal("private packet did not traverse read pump, netstack and write pump")
	}

	// Host TCP probes to 198.18.0.2:port must terminate locally inside netstack
	// without entering the promiscuous WAN TCP forwarder or admitting a flow.
	synSeg := make([]byte, 20)
	binary.BigEndian.PutUint16(synSeg[0:2], source.Port())
	binary.BigEndian.PutUint16(synSeg[2:4], target.Port())
	binary.BigEndian.PutUint32(synSeg[4:8], 100)
	synSeg[12], synSeg[13] = 5<<4, 0x02 // data offset 5, SYN
	binary.BigEndian.PutUint16(synSeg[14:16], 65535)
	binary.BigEndian.PutUint16(synSeg[16:18], ^packet.Sum(synSeg, packet.Pseudo(source.Addr(), target.Addr(), 6, len(synSeg))))
	tun.In <- packet.IP(source.Addr(), target.Addr(), 6, synSeg)
	select {
	case got := <-tun.Out:
		if len(got) < 40 || got[9] != 6 || got[33]&0x12 != 0x12 {
			t.Fatalf("expected local TCP SYN-ACK from private endpoint, got: %x", got)
		}
	case <-time.After(time.Second):
		t.Fatal("private TCP endpoint did not answer SYN locally")
	}
	if snap := e.Table.Stats(); snap.Flows != 0 || snap.Admitted != 0 {
		t.Fatalf("private TCP probe leaked into flow table: %+v", snap)
	}
}
