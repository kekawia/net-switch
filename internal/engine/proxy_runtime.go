package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/kekawia/net-switch/internal/engine/flowapi"
	"github.com/kekawia/net-switch/internal/engine/platform"
	"github.com/kekawia/net-switch/internal/engine/probe"
	"github.com/kekawia/net-switch/internal/engine/proxy"
)

func osLines(lines []platform.Line) []platform.Line {
	out := make([]platform.Line, 0, len(lines))
	for _, l := range lines {
		if l.Proxy != nil {
			continue
		}
		out = append(out, l)
	}
	return out
}

// SetProxyCredentials atomically replaces the engine's in-memory proxy credentials map.
func (e *Engine) SetProxyCredentials(creds map[string]proxy.Credentials) {
	if e.proxy != nil {
		e.proxy.SetCredentials(creds)
	}
}

// VPNFirewall is the kill switch the engine stepped aside for, nil once that
// changed or routing started again.
func (e *Engine) VPNFirewall() *platform.VPNFirewall {
	fw := e.vpnFirewall.Load()
	if fw == nil {
		return nil
	}
	cp := *fw
	return &cp
}

// StepAsideForVPNFirewall tears down capture routes and TUN cleanly when a foreign
// VPN kill switch blocks TUN capture, leaving normal OS/VPN traffic unimpeded.
func (e *Engine) StepAsideForVPNFirewall(ctx context.Context, fw platform.VPNFirewall) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.stepAsideLocked(ctx, fw)
}

func (e *Engine) stepAsideLocked(ctx context.Context, fw platform.VPNFirewall) error {
	fw.Blocker = Clip(fw.Blocker, 128)
	fw.Reason = Clip(fw.Reason, 256)
	e.vpnFirewall.Store(&fw)
	e.lastError = errors.New(fw.Reason)
	err := e.stopLocked(context.WithoutCancel(ctx))
	e.Table.Emit(flowapi.Event{Type: "vpnFirewall", Message: fw.Reason})
	if routes, ok := e.deps.Routes.(vpnFirewallWatcher); ok && err == nil {
		go e.awaitVPNFirewall(&fw, routes, time.NewTicker(vpnFirewallLook))
	}
	return err
}

// vpnFirewallWatcher tells whether the kill switch that blocked the last start
// or the running capture has changed since. It must be cheap and create nothing.
type vpnFirewallWatcher interface{ VPNFirewallChanged() bool }

// vpnFirewallLook is how often a stepped-aside engine looks at the kill switch,
// vpnFirewallLooks how many looks in a row must find it changed: a VPN that
// switches servers takes its firewall down and puts it up again. The time is a
// variable only so the pure test can shorten the wait.
var vpnFirewallLook = time.Second

const vpnFirewallLooks = 3

// awaitVPNFirewall turns the shown error into routing off once the kill switch
// changed. Control starts routing that is off and still wanted, and that start
// checks again. Trying instead of looking would create the card every time.
func (e *Engine) awaitVPNFirewall(fw *platform.VPNFirewall, routes vpnFirewallWatcher, tick *time.Ticker) {
	defer tick.Stop()
	for changed := 0; changed < vpnFirewallLooks; {
		select {
		case <-e.root.Done():
			return
		case <-tick.C:
		}
		if e.vpnFirewall.Load() != fw {
			return // another start already looked for itself
		}
		if routes.VPNFirewallChanged() {
			changed++
		} else {
			changed = 0
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.vpnFirewall.CompareAndSwap(fw, nil) {
		e.lastError = nil
		e.live.Store(&liveState{status: "off"})
	}
}

// WrapProber returns a ConfiguredProber that probes proxy lines through e.proxy
// while delegating physical and VPN lines to base.
func (e *Engine) WrapProber(base platform.Prober) platform.Prober {
	if base == nil && e.proxy == nil {
		return nil
	}
	return &engineProber{engine: e, base: base}
}

type engineProber struct {
	engine *Engine
	base   platform.Prober
}

func (p *engineProber) Probe(ctx context.Context, line, operator string) (platform.ProbeResult, error) {
	return p.ProbeConfigured(ctx, line, platform.ProbeRequest{Operator: operator})
}

// ProbeConfigured also tells Auto balancing when a line passed: dials that nobody
// answered were then to servers that are gone.
func (p *engineProber) ProbeConfigured(ctx context.Context, line string, req platform.ProbeRequest) (platform.ProbeResult, error) {
	res, err := p.probe(ctx, line, req)
	if err == nil && res.OK && p.engine.Table != nil {
		p.engine.Table.LineProved(line)
	}
	return res, err
}

func (p *engineProber) probe(ctx context.Context, line string, req platform.ProbeRequest) (platform.ProbeResult, error) {
	if p.engine.proxy != nil {
		if cfg, isProxy := p.engine.proxy.LineConfig(line); isProxy {
			return p.probeProxyLine(ctx, line, cfg, req)
		}
	}
	if p.base == nil {
		return platform.ProbeResult{}, platform.ErrNotYet
	}
	if configured, ok := p.base.(platform.ConfiguredProber); ok {
		return configured.ProbeConfigured(ctx, line, req)
	}
	if req.Target != "" || req.Quick || req.Custom {
		return platform.ProbeResult{}, errors.New("configured probes unavailable")
	}
	return p.base.Probe(ctx, line, req.Operator)
}

func (p *engineProber) probeProxyLine(ctx context.Context, line string, cfg platform.ProxyLine, req platform.ProbeRequest) (platform.ProbeResult, error) {
	res, err := probe.Run(ctx, req, probe.Options{
		TLS: p.engine.deps.ProbeTLS,
		Dial: func(dialCtx context.Context, dst netip.AddrPort) (net.Conn, error) {
			state, _ := p.engine.LiveState()
			if state != "on" {
				return nil, probe.ErrUnavailable
			}
			return p.engine.proxy.DialTCP(dialCtx, line, dst)
		},
	})
	if err != nil || !res.OK {
		return res, err
	}
	if cfg.Protocol == "socks5" && cfg.UDP {
		uCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		uConn, uErr := p.engine.proxy.OpenUDP(uCtx, line, false)
		cancel()
		udpOK := uErr == nil
		if uConn != nil {
			_ = uConn.Close()
		}
		res.UDPOK = &udpOK
	}
	return res, nil
}

// TestProxyLine executes an isolated connectivity check against a candidate proxy
// without mutating compiled policy or saved secrets.
func (e *Engine) TestProxyLine(ctx context.Context, spec platform.ProxyLine, creds proxy.Credentials, target string) (platform.ProxyTestResult, error) {
	if spec.Carrier == "" {
		spec.Carrier = proxy.CarrierLocal
	}
	if spec.Carrier != proxy.CarrierLocal {
		state, _ := e.LiveState()
		if state != "on" {
			return platform.ProxyTestResult{
				OK:        false,
				ErrorKind: "engineOff",
				Error:     "Turn on routing first to test a proxy through another line.",
			}, nil
		}
	}
	const testID = "_proxy_test"
	const credID = "_proxy_test_cred"
	if !creds.Empty() {
		spec.CredentialsRef = credID
	} else {
		spec.CredentialsRef = ""
	}
	d := proxy.NewDialer(e.deps.Dialer, proxy.Options{
		MaxHandshakes:      4,
		MaxUDPAssociations: 4,
		TLSConfig:          e.deps.ProbeTLS,
	})
	d.SetLines([]platform.Line{{ID: testID, Proxy: &spec}})
	if !creds.Empty() {
		d.SetCredentials(map[string]proxy.Credentials{credID: creds})
	}

	req := platform.ProbeRequest{Operator: "quick:cloudflare", Quick: true}
	if target != "" {
		req = platform.ProbeRequest{Target: target, Quick: true, Custom: true}
	}
	var dialErr error
	pr, err := probe.Run(ctx, req, probe.Options{
		TLS: e.deps.ProbeTLS,
		Dial: func(dialCtx context.Context, dst netip.AddrPort) (net.Conn, error) {
			c, dErr := d.DialTCP(dialCtx, testID, dst)
			if dErr != nil {
				dialErr = dErr
			}
			return c, dErr
		},
	})
	if err != nil {
		return platform.ProxyTestResult{}, err
	}
	out := platform.ProxyTestResult{
		OK:        pr.OK,
		LatencyMS: pr.LatencyMS,
	}
	if !pr.OK {
		out.Error = Clip(pr.Error, 256)
		out.ErrorKind = "unreachable"
		var pe *proxy.Error
		if errors.As(dialErr, &pe) {
			out.ErrorKind = pe.Kind.String()
		}
		return out, nil
	}

	if spec.Protocol == "socks5" {
		testUDP := spec
		testUDP.UDP = true
		d.SetLines([]platform.Line{{ID: testID, Proxy: &testUDP}})
		uCtx, cancelU := context.WithTimeout(ctx, 2*time.Second)
		uConn, uErr := d.OpenUDP(uCtx, testID, false)
		cancelU()
		udpOK := uErr == nil
		if uConn != nil {
			_ = uConn.Close()
		}
		out.UDPOK = &udpOK
	} else {
		udpOK := false
		out.UDPOK = &udpOK
	}

	if target == "" {
		v6Ctx, cancelV6 := context.WithTimeout(ctx, 1500*time.Millisecond)
		v6Conn, v6Err := d.DialTCP(v6Ctx, testID, netip.MustParseAddrPort("[2606:4700:4700::1111]:443"))
		cancelV6()
		v6OK := v6Err == nil
		if v6Conn != nil {
			_ = v6Conn.Close()
		}
		out.IPv6OK = &v6OK
	}
	return out, nil
}
