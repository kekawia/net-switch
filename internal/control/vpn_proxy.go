package control

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/kekawia/net-switch/internal/apps"
	"github.com/kekawia/net-switch/internal/control/engine"
	"github.com/kekawia/net-switch/internal/engine/platform"
	"github.com/kekawia/net-switch/internal/engine/policy"
	"github.com/kekawia/net-switch/internal/engine/probe"
	"github.com/kekawia/net-switch/internal/engine/proxy"
	js "github.com/kekawia/net-switch/internal/jsvalue"
	"github.com/kekawia/net-switch/internal/lines"
)

const (
	// heldRetryMS spaces out starts that a VPN's kill switch refuses. Each one
	// creates the card, and a firewall can change many times in a row.
	heldRetryMS = 30000
	// networkSettleMS: a VPN takes its card, its routes and its firewall down
	// one after another. A change counts once nothing more has changed for this.
	networkSettleMS = 5000
	// vpnTrialMS is how long a VPN that adds itself has to work with Net Switch
	// before its line stays whatever the VPN does.
	vpnTrialMS = 30000
)

// steppedAside reports whether a VPN's kill switch keeps the engine from
// routing. That is no failure: normal internet works, over the VPN.
func steppedAside(s engine.Snapshot) bool { return s.VPNFirewall != nil && s.VPNFirewall.SteppedOut }

// waitsForVPNLocked reports whether routing waits for a VPN's kill switch to
// let it work again. The engine watches that firewall itself and reports
// routing off once it changed. A VPN can leave a part of it behind that blocks
// nothing, so a change in the PC's VPNs or internet lines is worth a try too.
func (c *Core) waitsForVPNLocked(s engine.Snapshot) bool {
	if !steppedAside(s) {
		c.heldAt = 0
		return false
	}
	now := c.now()
	if c.heldAt == 0 {
		c.heldAt = now
	}
	return c.networkAt <= c.heldAt || now-c.networkAt < networkSettleMS
}

// dropHeldVPNsLocked takes back VPN lines that added themselves just before
// Net Switch stepped aside: the VPN is seen a moment before its kill switch. No
// app can go over such a VPN while Net Switch routes, and its line would leave
// the PC without internet once the person turns the VPN off.
func (c *Core) dropHeldVPNsLocked(items []lines.Line) ([]lines.Line, bool) {
	left := slices.DeleteFunc(slices.Clone(items), func(l lines.Line) bool {
		at, added := c.vpnAddedAt[l.ID]
		return added && c.now()-at < vpnTrialMS
	})
	return left, len(left) != len(items)
}

// tryVPNLocked gives a VPN's line that nobody ever changed the trial of a new
// one when the VPN connects. Versions up to 1.2.4 made such a line for every
// VPN, also for those whose kill switch never let Net Switch route.
func (c *Core) tryVPNLocked(l lines.Line, items []lines.Line) {
	if _, tried := c.vpnAddedAt[l.ID]; tried || l.IsOnlyChosen() || l.AllowsFallback() || l.Metered || l.Cap != nil || l.Label != l.Alias {
		return
	}
	l.OnlyChosen = ptr(true)
	if !c.appsUseLocked(l, items) { // no app was put on it
		c.vpnAddedAt[l.ID] = c.now()
	}
}

// noteNetworkLocked keeps when the PC's connected VPNs or its internet lines
// last changed.
func (c *Core) noteNetworkLocked() {
	var parts []string
	for _, v := range c.vpnAdapters {
		if v["connected"] == true {
			parts = append(parts, fmt.Sprintf("vpn %v %v", v["alias"], v["hasDefaultRoute"]))
		}
	}
	for _, r := range c.routes {
		parts = append(parts, fmt.Sprintf("line %v", r["interfaceAddress"]))
	}
	slices.Sort(parts)
	if network := strings.Join(parts, "\n"); network != c.network {
		c.network, c.networkAt = network, c.now()
	}
}

func isCaptureAlias(alias string) bool {
	lower := strings.ToLower(strings.TrimSpace(alias))
	return lower == "netswitch" || lower == "netswitch0"
}

func hasVirtualLines(items []lines.Line) bool {
	for _, l := range items {
		if l.VPN || l.Proxy != nil {
			return true
		}
	}
	return false
}

func hasProxyLines(items []lines.Line) bool {
	for _, l := range items {
		if l.Proxy != nil {
			return true
		}
	}
	return false
}

func primaryPhysicalIndex(items []lines.Line) int {
	for i, l := range items {
		if !l.VPN && l.Proxy == nil {
			return i
		}
	}
	return -1
}

func clearPrimaryPhysicalStrict(items []lines.Line) {
	if idx := primaryPhysicalIndex(items); idx >= 0 {
		items[idx].Strict = false
	}
}

// policyLinesLocked orders lines for compiled engine policy:
//   - Physical-only lists keep their exact saved order.
//   - An exclude-mode VPN (!IsOnlyChosen) moves to index 0 so unpinned apps
//     follow the VPN while apps pinned to physical lines bypass it.
//   - Otherwise, if index 0 is a chosen-only virtual line and a physical line
//     exists, the first physical line moves to index 0 so unpinned apps never
//     land on a chosen-only VPN or proxy.
func (c *Core) policyLinesLocked(items []lines.Line) []lines.Line {
	if !hasVirtualLines(items) || len(items) <= 1 {
		return items
	}
	for i, l := range items {
		if l.IsVirtual() && !l.IsOnlyChosen() {
			if i == 0 {
				return items
			}
			out := make([]lines.Line, 0, len(items))
			out = append(out, items[i])
			out = append(out, items[:i]...)
			out = append(out, items[i+1:]...)
			return out
		}
	}
	if items[0].IsVirtual() {
		if phys := primaryPhysicalIndex(items); phys > 0 {
			out := make([]lines.Line, 0, len(items))
			out = append(out, items[phys])
			out = append(out, items[:phys]...)
			out = append(out, items[phys+1:]...)
			return out
		}
	}
	return items
}

// defaultHomeLineLocked returns the line unpinned apps use when Combine is off:
// index 0 of policyLinesLocked (which puts an exclude-mode VPN first, or skips
// a chosen-only virtual line saved at index 0).
func (c *Core) defaultHomeLineLocked(items []lines.Line) string {
	ordered := c.policyLinesLocked(items)
	if len(ordered) == 0 {
		return ""
	}
	return ordered[0].ID
}

func primaryDisplayID(items []lines.Line) string {
	for _, l := range items {
		if l.IsVirtual() && !l.IsOnlyChosen() {
			return l.ID
		}
	}
	if idx := primaryPhysicalIndex(items); idx >= 0 {
		return items[idx].ID
	}
	if len(items) > 0 {
		return items[0].ID
	}
	return ""
}

func prepareVPNAdapters(v any) []map[string]any {
	list, ok := v.([]any)
	if !ok || len(list) == 0 {
		return nil
	}
	out := make([]map[string]any, 0, len(list))
	for _, raw := range list {
		m := js.Object(raw)
		if m == nil {
			continue
		}
		alias := js.Text(m["alias"])
		if alias == "" || isCaptureAlias(alias) {
			continue
		}
		ips := array(m["ipv4s"])
		active := m["status"] == "Up" && (len(ips) > 0 || m["ipv6"] == true)
		cp := map[string]any{}
		for k, val := range m {
			cp[k] = val
		}
		cp["connected"] = active
		out = append(out, cp)
	}
	return out
}

func (c *Core) findVPNAdapterLocked(alias, guid string) map[string]any {
	norm := func(s string) string { return strings.ToLower(strings.NewReplacer("{", "", "}", "").Replace(s)) }
	if guid != "" {
		for _, v := range c.vpnAdapters {
			if g := js.Text(v["guid"]); g != "" && norm(g) == norm(guid) {
				return v
			}
		}
	}
	for _, v := range c.vpnAdapters {
		if js.Text(v["alias"]) == alias {
			return v
		}
	}
	return nil
}

// ordinaryAdaptersLocked are the adapters without the VPNs, which the platform
// lists with the others and once more by themselves.
func (c *Core) ordinaryAdaptersLocked() []map[string]any {
	out := make([]map[string]any, 0, len(c.adapters))
	for _, a := range c.adapters {
		if c.findVPNAdapterLocked(js.Text(a["alias"]), js.Text(a["guid"])) == nil {
			out = append(out, a)
		}
	}
	return out
}

// isDialledLocked reports whether a line's adapter is an internet connection
// the PC dials itself, such as PPPoE.
func (c *Core) isDialledLocked(l lines.Line) bool {
	return slices.ContainsFunc(c.adapters, func(a map[string]any) bool {
		return a["dialled"] == true && (a["alias"] == l.Alias || l.GUID != nil && a["guid"] == *l.GUID)
	})
}

// asOrdinaryLine turns a line that an earlier version took for a VPN into an
// ordinary one, which can combine and fail over. It keeps its name, its apps
// and its part: the line every app followed becomes the main line, one for
// chosen apps stays that.
func asOrdinaryLine(items []lines.Line, i int) []lines.Line {
	l := items[i]
	kind := "dialup"
	l.Kind, l.VPN, l.Strict, l.OnlyChosen, l.Fallback = &kind, false, l.IsOnlyChosen(), nil, nil
	rest := slices.Delete(slices.Clone(items), i, i+1)
	if !l.Strict {
		i = 0
	}
	items = slices.Insert(rest, i, l)
	clearPrimaryPhysicalStrict(items)
	return items
}

// leftOutLocked is what the route list of a connected VPN line leaves out.
func (c *Core) leftOutLocked(l lines.Line) []netip.Prefix {
	var out []netip.Prefix
	for _, v := range array(c.findVPNAdapterLocked(l.Alias, ptrStringValue(l.GUID))["leftOut"]) {
		if p, err := netip.ParsePrefix(js.Text(v)); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// appsUseLocked reports whether apps go out over a VPN or proxy line: all that
// have no line of their own, those put on it, or those of a proxy that goes
// out over it.
func (c *Core) appsUseLocked(l lines.Line, items []lines.Line) bool {
	if !l.IsOnlyChosen() || slices.ContainsFunc(c.pinsLocked(), func(p apps.Pin) bool { return p.LineID == l.ID }) {
		return true
	}
	for _, app := range c.placesLocked() {
		if slices.ContainsFunc(app.Places, func(p policy.Place) bool { return p.Line == l.ID }) {
			return true
		}
	}
	return l.VPN && slices.ContainsFunc(items, func(other lines.Line) bool {
		return other.Proxy != nil && other.Proxy.Carrier == l.ID && c.appsUseLocked(other, items)
	})
}

// blocksAppsLocked reports whether a VPN or proxy line keeps its apps from the
// internet right now, so nothing goes out next to it. A used-up data cap has
// words of its own.
func (c *Core) blocksAppsLocked(l lines.Line, s engine.Snapshot) bool {
	return l.IsVirtual() && s.Status == "on" && !c.exhausted[l.ID] && slices.Contains(s.Policy.Blocked, l.ID)
}

// tellBlockedLocked tells when such a line starts to block its apps, and when
// it is back. That is what a person notices. That the VPN itself went off they
// often did on purpose, and while routing is off it blocks nothing.
func (c *Core) tellBlockedLocked(s engine.Snapshot) {
	if c.wanted && s.Status != "on" {
		return // a restart: what was blocked is blocked again in a moment
	}
	items := c.itemsLocked()
	for _, l := range items {
		ln := c.lanes[l.ID]
		blocks := c.blocksAppsLocked(l, s)
		if ln == nil || blocks == ln.blocks {
			continue
		}
		ln.blocks = blocks
		if blocks {
			c.noteLocked("blocked", l.ID, c.blockedTextLocked(l, items))
		} else if s.Status == "on" && ln.health.Up != nil && *ln.health.Up {
			c.noteLocked("up", l.ID, l.Label+" is back.")
		}
	}
}

func (c *Core) blockedTextLocked(l lines.Line, items []lines.Line) string {
	what := l.Label + " is off."
	if l.Proxy != nil {
		what = l.Label + " isn’t working."
	} else if reason := c.lanes[l.ID].health.Reason; reason != nil && *reason == "no internet" {
		what = l.Label + " doesn’t reach the internet."
	}
	who := "your apps"
	if l.IsOnlyChosen() {
		who = "the apps on it"
	}
	text := what + " Net Switch is blocking " + who + " so nothing leaks."
	for _, other := range items { // the line the window's button moves them to
		if ln := c.lanes[other.ID]; lines.IsOpenLine(other, c.exhausted) && ln != nil && ln.health.Up != nil && *ln.health.Up {
			return text + " Open Net Switch to use " + other.Label + "."
		}
	}
	return text
}

func (c *Core) vpnHasIPv6Locked(alias string) bool {
	if v := c.findVPNAdapterLocked(alias, ""); v != nil {
		return v["ipv6"] == true
	}
	for _, a := range c.adapters {
		if a["alias"] == alias && a["ipv6"] == true {
			return true
		}
	}
	return false
}

func (c *Core) virtualPrerequisiteLocked(item lines.Line, items []lines.Line) (address bool, route bool) {
	if item.Proxy != nil {
		carrier := item.Proxy.Carrier
		if carrier == "local" {
			return true, true
		}
		var carrierLine *lines.Line
		if carrier == "" || carrier == "main" {
			if idx := primaryPhysicalIndex(items); idx >= 0 {
				carrierLine = &items[idx]
			} else {
				for i := range items {
					if items[i].Proxy == nil {
						carrierLine = &items[i]
						break
					}
				}
			}
		} else {
			for i := range items {
				if items[i].ID == carrier && items[i].Proxy == nil {
					carrierLine = &items[i]
					break
				}
			}
		}
		if carrierLine == nil {
			return false, false
		}
		if cl := c.lanes[carrierLine.ID]; cl != nil && cl.health.Up != nil {
			ok := *cl.health.Up
			return ok, ok
		}
		if carrierLine.VPN {
			return c.virtualPrerequisiteLocked(*carrierLine, items)
		}
		for _, a := range c.adapters {
			if a["alias"] == carrierLine.Alias {
				hasIP := len(array(a["ipv4s"])) > 0 || (item.Proxy.IPv6 && a["ipv6"] == true)
				return hasIP, hasIP
			}
		}
		return false, false
	}
	if v := c.findVPNAdapterLocked(item.Alias, ptrStringValue(item.GUID)); v != nil {
		active := v["status"] == "Up" && (len(array(v["ipv4s"])) > 0 || v["ipv6"] == true)
		return active, active
	}
	for _, a := range c.adapters {
		if a["alias"] == item.Alias {
			active := a["status"] == "Up" && (len(array(a["ipv4s"])) > 0 || a["ipv6"] == true)
			return active, active
		}
	}
	return false, false
}

func ptrStringValue(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func (c *Core) removedVPNsLocked() []string {
	var out []string
	for _, v := range array(c.values["removedVpns"]) {
		if s := js.Text(v); s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func nextUniqueLineID(items []lines.Line, source lines.IDSource) string {
	if source == nil {
		source = lines.RandomID
	}
	taken := map[string]bool{}
	for _, l := range items {
		taken[l.ID] = true
	}
	for {
		id := source()
		if !taken[id] {
			return id
		}
	}
}

// ProxyCredentials resolves sealed credentials for all configured proxy lines.
// When no proxy line uses authentication, it returns nil without disk I/O.
func (c *Core) ProxyCredentials() (map[string]proxy.Credentials, error) {
	c.mu.Lock()
	items := c.itemsLocked()
	store := c.secrets
	c.mu.Unlock()
	if store == nil {
		return nil, nil
	}
	var refs []string
	for _, l := range items {
		if l.Proxy != nil && l.Proxy.CredentialsRef != "" {
			refs = append(refs, l.Proxy.CredentialsRef)
		}
	}
	if len(refs) == 0 {
		return nil, nil
	}
	return store.Resolve(refs)
}

func (c *Core) syncEngineCredentials(ctx context.Context) error {
	pe, ok := c.op.Engine.(engine.ProxyRuntime)
	if !ok {
		return nil
	}
	creds, err := c.ProxyCredentials()
	if err != nil {
		return err
	}
	return pe.SyncProxyCredentials(ctx, creds)
}

func (c *Core) proxyStateJSONLocked(spec *lines.ProxySpec) map[string]any {
	if spec == nil {
		return nil
	}
	hasAuth := spec.CredentialsRef != ""
	username := ""
	if hasAuth && c.secrets != nil {
		if creds, _, ok, err := c.secrets.Get(spec.CredentialsRef); err == nil && ok {
			username = creds.Username
		}
	}
	out := map[string]any{
		"protocol": spec.Protocol,
		"server":   spec.Server,
		"carrier":  spec.Carrier,
		"udp":      spec.UDP,
		"ipv6":     spec.IPv6,
		"hasAuth":  hasAuth,
	}
	if spec.ServerName != "" {
		out["serverName"] = spec.ServerName
	}
	if username != "" {
		out["username"] = username
	}
	return out
}

func validateCarrier(carrier string, selfID string, items []lines.Line) (string, error) {
	trimmed := strings.TrimSpace(carrier)
	if trimmed == "" {
		trimmed = "main"
	}
	if trimmed == "local" || trimmed == "main" {
		return trimmed, nil
	}
	if trimmed == selfID {
		return "", bad("A proxy line can’t use itself as its carrier.")
	}
	for _, l := range items {
		if l.ID == trimmed {
			if l.Proxy != nil {
				return "", bad("Choose a normal or VPN connection to carry this proxy, not another proxy.")
			}
			return trimmed, nil
		}
	}
	return "", bad("Choose which connection reaches this proxy server.")
}

func parseProxyInput(raw any, selfID string, items []lines.Line) (*lines.ProxySpec, string, string, bool, bool, error) {
	m := js.Object(raw)
	if m == nil {
		return nil, "", "", false, false, bad("Enter the proxy details, then try again.")
	}
	proto := strings.ToLower(js.Trim(js.Text(m["protocol"])))
	if proto != "socks5" && proto != "http" && proto != "https" {
		return nil, "", "", false, false, bad("Choose SOCKS5, HTTP CONNECT, or HTTPS CONNECT.")
	}
	server, ok := lines.ValidHostPort(js.Text(m["server"]))
	if !ok {
		return nil, "", "", false, false, bad("Enter the proxy server as host:port, like 127.0.0.1:1080.")
	}
	var serverName string
	if proto == "https" {
		sni, sniOK := lines.ValidServerName(js.Text(m["serverName"]))
		if !sniOK {
			return nil, "", "", false, false, bad("Enter a valid TLS server name.")
		}
		serverName = sni
	}
	carrier, err := validateCarrier(js.Text(m["carrier"]), selfID, items)
	if err != nil {
		return nil, "", "", false, false, err
	}
	username := strings.TrimSpace(js.Text(m["username"]))
	password := js.Text(m["password"])
	if len(username) > 255 || len(password) > 255 {
		return nil, "", "", false, false, bad("Keep the proxy username and password under 255 characters.")
	}
	spec := &lines.ProxySpec{
		Protocol:   proto,
		Server:     server,
		ServerName: serverName,
		Carrier:    carrier,
		UDP:        m["udp"] == true && proto == "socks5",
		IPv6:       m["ipv6"] == true,
	}
	return spec, username, password, m["keepPassword"] == true, m["clearAuth"] == true, nil
}

func resolveRuntimeCarrier(carrier string, items []lines.Line) string {
	if carrier == "local" {
		return "local"
	}
	if carrier != "" && carrier != "main" {
		for _, l := range items {
			if l.ID == carrier && l.Proxy == nil {
				return carrier
			}
		}
	}
	if idx := primaryPhysicalIndex(items); idx >= 0 {
		return items[idx].ID
	}
	for _, l := range items {
		if l.Proxy == nil {
			return l.ID
		}
	}
	return "local"
}

func (c *Core) testProxyAction(ctx context.Context, b map[string]any) (any, error) {
	c.mu.Lock()
	items := c.itemsLocked()
	targets := probeTargets(c.values["probeTargets"], c.values["probeTargetsCustom"] == true)
	custom := customTargets(c.values["probeTargets"], c.values["probeTargetsCustom"] == true)
	store := c.secrets
	c.mu.Unlock()

	editID := js.Text(b["id"])
	spec, username, password, keepPassword, clearAuth, err := parseProxyInput(b["proxy"], editID, items)
	if err != nil {
		return nil, err
	}
	if !clearAuth && password == "" && keepPassword && editID != "" && store != nil {
		for _, l := range items {
			if l.ID == editID && l.Proxy != nil && l.Proxy.CredentialsRef != "" {
				if saved, _, ok, gErr := store.Get(l.Proxy.CredentialsRef); gErr == nil && ok {
					if username == "" {
						username = saved.Username
					}
					password = saved.Password
				}
				break
			}
		}
	}
	if clearAuth {
		username, password = "", ""
	}

	target := ""
	if custom && len(targets) > 0 {
		target = targets[0]
	} else if t := strings.TrimSpace(js.Text(b["target"])); t != "" {
		if ap, pErr := netip.ParseAddrPort(t); pErr == nil && ap.Port() != 0 {
			target = ap.String()
		}
	}

	resolvedCarrier := resolveRuntimeCarrier(spec.Carrier, items)
	pLine := platform.ProxyLine{
		Protocol:   spec.Protocol,
		Server:     spec.Server,
		ServerName: spec.ServerName,
		Carrier:    resolvedCarrier,
		UDP:        spec.UDP,
	}

	testCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	var res platform.ProxyTestResult
	usedEngine := false
	if pe, ok := c.op.Engine.(engine.ProxyRuntime); ok {
		engRes, engErr := pe.TestProxyLine(testCtx, engine.ProxyTestRequest{
			Line:     pLine,
			Username: username,
			Password: password,
			Target:   target,
		})
		if engErr == nil {
			res = engRes
			usedEngine = true
		}
	}

	if !usedEngine {
		if spec.Carrier != "local" {
			res = platform.ProxyTestResult{
				OK:        false,
				ErrorKind: "engineOff",
				Error:     "Turn on routing first to test a proxy through another line.",
			}
		} else {
			res = runLocalProxyTest(testCtx, pLine, proxy.Credentials{Username: username, Password: password}, target)
		}
	}

	return map[string]any{
		"ok":        res.OK,
		"latencyMs": res.LatencyMS,
		"udpOk":     res.UDPOK,
		"ipv6Ok":    res.IPv6OK,
		"errorKind": res.ErrorKind,
		"error":     res.Error,
	}, nil
}

func runLocalProxyTest(ctx context.Context, spec platform.ProxyLine, creds proxy.Credentials, target string) platform.ProxyTestResult {
	const testID = "_proxy_test"
	const credID = "_proxy_test_cred"
	spec.Carrier = proxy.CarrierLocal
	if !creds.Empty() {
		spec.CredentialsRef = credID
	}
	d := proxy.NewDialer(nil, proxy.Options{
		MaxHandshakes:      4,
		MaxUDPAssociations: 4,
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
		Dial: func(dialCtx context.Context, dst netip.AddrPort) (net.Conn, error) {
			conn, dErr := d.DialTCP(dialCtx, testID, dst)
			if dErr != nil {
				dialErr = dErr
			}
			return conn, dErr
		},
	})
	if err != nil {
		return platform.ProxyTestResult{OK: false, ErrorKind: "unreachable", Error: err.Error()}
	}
	out := platform.ProxyTestResult{OK: pr.OK, LatencyMS: pr.LatencyMS}
	if !pr.OK {
		out.Error = pr.Error
		if len(out.Error) > 256 {
			out.Error = out.Error[:256]
		}
		out.ErrorKind = "unreachable"
		var pe *proxy.Error
		if errors.As(dialErr, &pe) {
			out.ErrorKind = pe.Kind.String()
		}
		return out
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
	return out
}

func cleanLineLabel(raw any, fallback string, existing []lines.Line) (string, error) {
	if raw == nil {
		return lines.UniqueLabel(fallback, existing), nil
	}
	label := js.Trim(js.Text(raw))
	if label == "" {
		return lines.UniqueLabel(fallback, existing), nil
	}
	if len(utf16.Encode([]rune(label))) > 40 {
		return "", bad("Give the line a name of up to 40 characters.")
	}
	return label, nil
}
