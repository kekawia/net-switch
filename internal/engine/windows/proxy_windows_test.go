//go:build windows

package winengine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/engine/platform"
	"github.com/kekawia/net-switch/internal/engine/proxy"
)

func newLoopbackCarrierDialer(t *testing.T, lineID string) *Dialer {
	t.Helper()
	routes := &Routes{}
	a := loopbackLine(t)
	a.Up = true
	a.Default4 = true
	a.Addresses = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	a.Valid = append([]netip.Addr(nil), a.Addresses...)
	routes.publishBindings(bindingTable{lineID: a})

	d, err := NewDialer(routes)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	})
	return d
}

func startTCPEcho(t *testing.T) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return unmapped(ln.Addr().(*net.TCPAddr).AddrPort())
}

func startUDPEcho(t *testing.T) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDPAddrPort(buf[:n], from)
		}
	}()
	return unmapped(pc.LocalAddr().(*net.UDPAddr).AddrPort())
}

func startTestHTTPConnectProxy(t *testing.T, tlsCfg *tls.Config) netip.AddrPort {
	t.Helper()
	rawLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var ln net.Listener = rawLn
	if tlsCfg != nil {
		ln = tls.NewListener(rawLn, tlsCfg)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				br := bufio.NewReader(client)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				up, err := net.DialTimeout("tcp4", req.Host, 3*time.Second)
				if err != nil {
					_, _ = client.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
					return
				}
				defer up.Close()
				if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
					return
				}
				go func() { _, _ = io.Copy(up, br); _ = up.Close() }()
				_, _ = io.Copy(client, up)
			}(c)
		}
	}()
	return unmapped(rawLn.Addr().(*net.TCPAddr).AddrPort())
}

func startTestSOCKS5Proxy(t *testing.T) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveSOCKS5(c)
		}
	}()
	return unmapped(ln.Addr().(*net.TCPAddr).AddrPort())
}

func serveSOCKS5(client net.Conn) {
	defer client.Close()
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(client, hdr); err != nil || hdr[0] != 5 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}
	if _, err := client.Write([]byte{5, 0}); err != nil {
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(client, req); err != nil || req[0] != 5 {
		return
	}
	var host string
	switch req[3] {
	case 1:
		var ip [4]byte
		if _, err := io.ReadFull(client, ip[:]); err != nil {
			return
		}
		host = netip.AddrFrom4(ip).String()
	default:
		return
	}
	var pb [2]byte
	if _, err := io.ReadFull(client, pb[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(pb[:])

	switch req[1] {
	case 1: // CONNECT
		up, err := net.DialTimeout("tcp4", net.JoinHostPort(host, stringPort(port)), 3*time.Second)
		if err != nil {
			_, _ = client.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		defer up.Close()
		if _, err := client.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
			return
		}
		go func() { _, _ = io.Copy(up, client); _ = up.Close() }()
		_, _ = io.Copy(client, up)
	case 3: // UDP ASSOCIATE
		relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return
		}
		defer relay.Close()
		ap := relay.LocalAddr().(*net.UDPAddr).AddrPort()
		reply := []byte{5, 0, 0, 1, 127, 0, 0, 1, byte(ap.Port() >> 8), byte(ap.Port())}
		if _, err := client.Write(reply); err != nil {
			return
		}
		go func() {
			var clientPeer netip.AddrPort
			buf := make([]byte, 4096)
			out := make([]byte, 4096)
			for {
				n, from, err := relay.ReadFromUDPAddrPort(buf)
				if err != nil {
					return
				}
				if !clientPeer.IsValid() || from == clientPeer {
					dst, payload, err := proxy.DecodeSOCKS5UDP(buf[:n])
					if err != nil {
						continue
					}
					clientPeer = from
					_, _ = relay.WriteToUDPAddrPort(payload, dst)
					continue
				}
				total, _, err := proxy.EncodeSOCKS5UDP(out, from, buf[:n])
				if err == nil {
					_, _ = relay.WriteToUDPAddrPort(out[:total], clientPeer)
				}
			}
		}()
		_, _ = io.Copy(io.Discard, client)
	}
}

func stringPort(p uint16) string {
	var b [6]byte
	i := len(b)
	if p == 0 {
		return "0"
	}
	for p > 0 {
		i--
		b[i] = byte('0' + p%10)
		p /= 10
	}
	return string(b[i:])
}

func selfSignedProxyTLS(t *testing.T) (serverTLS, clientTLS *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "proxy.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		DNSNames:     []string{"proxy.test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}},
		&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
}

// Windows engine TCP relay sockets return errRelayOnly on blocking I/O. Remote
// proxies carried over a Windows line must use DialBlockingTCP so SOCKS5 (TCP
// and UDP ASSOCIATE), HTTP CONNECT, and HTTPS CONNECT all succeed end-to-end.
func TestWindowsRemoteProxiesOverNonLocalCarrier(t *testing.T) {
	base := newLoopbackCarrierDialer(t, "cable")
	tcpEcho := startTCPEcho(t)
	udpEcho := startUDPEcho(t)
	socksAP := startTestSOCKS5Proxy(t)
	httpAP := startTestHTTPConnectProxy(t, nil)
	serverTLS, clientTLS := selfSignedProxyTLS(t)
	httpsAP := startTestHTTPConnectProxy(t, serverTLS)

	d := proxy.NewDialer(base, proxy.Options{TLSConfig: clientTLS})
	d.SetLines([]platform.Line{
		{ID: "cable", Interface: "Ethernet"},
		{ID: "px-socks", Proxy: &platform.ProxyLine{Protocol: "socks5", Server: socksAP.String(), Carrier: "cable", UDP: true}},
		{ID: "px-http", Proxy: &platform.ProxyLine{Protocol: "http", Server: httpAP.String(), Carrier: "cable"}},
		{ID: "px-https", Proxy: &platform.ProxyLine{Protocol: "https", Server: httpsAP.String(), ServerName: "proxy.test", Carrier: "cable"}},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Verify DialTCP on the Windows base dialer still enforces relay-only.
	raw, err := base.DialTCP(ctx, "cable", tcpEcho)
	if err != nil {
		t.Fatalf("base.DialTCP: %v", err)
	}
	if _, rerr := raw.Write([]byte("x")); rerr != errRelayOnly {
		_ = raw.Close()
		t.Fatalf("base readySocket Write = %v, want errRelayOnly", rerr)
	}
	_ = raw.Close()

	// Every remote proxy protocol succeeds over the Windows carrier line.
	for _, lineID := range []string{"px-socks", "px-http", "px-https"} {
		t.Run(lineID, func(t *testing.T) {
			conn, err := d.DialFlowTCP(ctx, lineID, tcpEcho, platform.FlowIdentity{Destination: tcpEcho})
			if err != nil {
				t.Fatalf("DialFlowTCP(%s): %v", lineID, err)
			}
			defer conn.Close()
			want := []byte("hello over " + lineID)
			if _, err := conn.Write(want); err != nil {
				t.Fatalf("Write(%s): %v", lineID, err)
			}
			got := make([]byte, len(want))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatalf("ReadFull(%s): %v", lineID, err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("echo(%s) = %q, want %q", lineID, got, want)
			}
		})
	}

	// SOCKS5 UDP ASSOCIATE over the Windows carrier line (control TCP uses
	// DialBlockingTCP while data UDP uses Windows' native udpSocket).
	t.Run("px-socks-udp", func(t *testing.T) {
		u, err := d.OpenFlowUDP(ctx, "px-socks", false, platform.FlowIdentity{Destination: udpEcho})
		if err != nil {
			t.Fatalf("OpenFlowUDP: %v", err)
		}
		defer u.Close()
		want := []byte("windows remote socks5 udp")
		if _, err := u.WriteTo(want, udpEcho, false); err != nil {
			t.Fatalf("WriteTo: %v", err)
		}
		if err := u.WaitReadable(ctx); err != nil {
			t.Fatalf("WaitReadable: %v", err)
		}
		buf := make([]byte, 256)
		n, from, err := u.ReadFrom(buf)
		if err != nil {
			t.Fatalf("ReadFrom: %v", err)
		}
		if from != udpEcho || !bytes.Equal(buf[:n], want) {
			t.Fatalf("UDP echo = (%s, %q), want (%s, %q)", from, buf[:n], udpEcho, want)
		}
	})
}
