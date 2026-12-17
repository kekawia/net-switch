package engine

import (
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	ns "github.com/kekawia/net-switch/internal/engine/stack"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	gv "gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

type forwardingInfo struct {
	index int
	port  uint16
}
type forwardingCheck struct {
	*gonet.UDPConn
	tcpLn    *gonet.TCPListener
	done     chan struct{}
	tcpDone  chan struct{}
	delivery []*gonet.TCPListener
	accepts  sync.WaitGroup // the delivery listeners' accept loops
}

func (c *forwardingCheck) Close() {
	c.UDPConn.Close()
	<-c.done
	if c.tcpLn != nil {
		_ = c.tcpLn.Close()
		<-c.tcpDone
	}
	for _, listener := range c.delivery {
		_ = listener.Close()
	}
	c.accepts.Wait()
}

// DeliveryChecker finds out, before capture, how the OS takes TCP data from the
// TUN, and adapts the TUN to it. It connects through the TUN to the two
// addresses below, next to the TUN's own, where the engine's stack sends
// DeliveryAnswer bytes for a byte it receives. No app's traffic is involved.
type DeliveryChecker interface{ CheckDelivery(context.Context) }

const DeliveryAnswer = 32

var (
	DeliveryCheckIPv4 = netip.MustParseAddrPort("198.18.0.2:7")
	DeliveryCheckIPv6 = netip.MustParseAddrPort("[fdfe:dcba:9876::2]:7")
)

// startDelivery answers a DeliveryChecker. Any app can connect here; all
// it gets is one answer of zeros.
func (c *forwardingCheck) startDelivery(s *gv.Stack) error {
	ipv6 := tcpip.AddrFrom16(DeliveryCheckIPv6.Addr().As16())
	if err := s.AddProtocolAddress(ns.NIC, tcpip.ProtocolAddress{Protocol: header.IPv6ProtocolNumber, AddressWithPrefix: ipv6.WithPrefix()}, gv.AddressProperties{}); err != nil {
		return errors.New(err.String())
	}
	for _, at := range []struct {
		network tcpip.NetworkProtocolNumber
		address tcpip.Address
		port    uint16
	}{
		{header.IPv4ProtocolNumber, tcpip.AddrFrom4(DeliveryCheckIPv4.Addr().As4()), DeliveryCheckIPv4.Port()},
		{header.IPv6ProtocolNumber, ipv6, DeliveryCheckIPv6.Port()},
	} {
		listener, err := gonet.ListenTCP(s, tcpip.FullAddress{NIC: ns.NIC, Addr: at.address, Port: at.port}, at.network)
		if err != nil {
			return err
		}
		c.delivery = append(c.delivery, listener)
		c.accepts.Go(func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				go answerDelivery(conn)
			}
		})
	}
	return nil
}

func answerDelivery(conn net.Conn) {
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return
	}
	if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
		return
	}
	if _, err := conn.Write(make([]byte, DeliveryAnswer)); err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, conn) // until the other side has seen enough
}

func (e *Engine) ForwardingCheck() (int, uint16) {
	if info := e.healthInfo.Load(); info != nil {
		return info.index, info.port
	}
	return 0, 0
}

// This endpoint is inside the child's netstack, not an OS listener. Its only
// valid sender is the host's TUN-bound socket carrying the private 256-bit key.
// A reply traverses both actual TUN pumps and gVisor UDP; no WAN is involved.
func (e *Engine) startForwardingCheck() error {
	if len(e.deps.HealthKey) == 0 {
		return nil
	}
	indexer, ok := e.deps.Routes.(interface{ ForwardingIndex() int })
	if !ok || len(e.deps.HealthKey) != 32 || indexer.ForwardingIndex() <= 0 {
		return errors.New("missing private forwarding identity")
	}
	addr := tcpip.AddrFrom4([4]byte{198, 18, 0, 2})
	if err := e.stack.AddProtocolAddress(ns.NIC, tcpip.ProtocolAddress{Protocol: header.IPv4ProtocolNumber, AddressWithPrefix: addr.WithPrefix()}, gv.AddressProperties{}); err != nil {
		return errors.New(err.String())
	}
	var queue waiter.Queue
	ep, err := e.stack.NewEndpoint(udp.ProtocolNumber, header.IPv4ProtocolNumber, &queue)
	if err != nil {
		return errors.New(err.String())
	}
	ep.SocketOptions().SetReceiveBufferSize(4096, true)
	ep.SocketOptions().SetSendBufferSize(4096, true)
	if err := ep.Bind(tcpip.FullAddress{NIC: ns.NIC, Addr: addr}); err != nil {
		ep.Close()
		return errors.New(err.String())
	}
	c := &forwardingCheck{UDPConn: gonet.NewUDPConn(&queue, ep), done: make(chan struct{})}
	port := uint16(c.LocalAddr().(*net.UDPAddr).Port)
	tcpLn, tcpErr := gonet.ListenTCP(e.stack, tcpip.FullAddress{NIC: ns.NIC, Addr: addr, Port: port}, header.IPv4ProtocolNumber)
	if tcpErr != nil {
		c.UDPConn.Close()
		return tcpErr
	}
	c.tcpLn = tcpLn
	c.tcpDone = make(chan struct{})
	key := append([]byte(nil), e.deps.HealthKey...)
	e.health = c
	e.healthInfo.Store(&forwardingInfo{indexer.ForwardingIndex(), port})
	go func() {
		defer close(c.tcpDone)
		for {
			conn, err := tcpLn.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	go func() {
		defer close(c.done)
		var b [41]byte
		for {
			n, peer, err := c.ReadFrom(b[:])
			if err != nil {
				return
			}
			from, ok := peer.(*net.UDPAddr)
			if !ok || !from.IP.Equal(net.IPv4(198, 18, 0, 1)) || n != 40 || subtle.ConstantTimeCompare(key, b[:32]) != 1 {
				continue
			}
			if _, err := c.WriteTo(b[:n], peer); err != nil {
				return
			}
		}
	}()
	if _, ok := e.deps.Routes.(DeliveryChecker); ok {
		return c.startDelivery(e.stack)
	}
	return nil
}
