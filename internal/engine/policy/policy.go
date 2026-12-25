// Package policy compiles immutable routing snapshots. Selection uses integer
// thresholds; neither source-port patterns nor prediction affect the sequence.
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"net/netip"
	"slices"

	"github.com/kekawia/net-switch/internal/engine/flowapi"
	"github.com/kekawia/net-switch/internal/engine/platform"
)

const Fibonacci uint64 = 0x9E3779B97F4A7C15

var ErrBlocked = errors.New("app is pinned to a blocked line")
var ErrAppBlocked = errors.New("app is cut off from the internet")
var ErrIPv6 = errors.New("IPv6 is disabled")

type Config struct {
	Lines    []platform.Line   `json:"lines"`
	AppLines map[string]string `json:"appLines"`
	// Places are per app, keyed like AppLines. Left out when empty, so an
	// engine from before places reads every policy without them.
	Places map[string][]Place `json:"places,omitempty"`
	// BlockedApps are apps cut off from the internet, keyed like AppLines:
	// every new connection of theirs is refused, whatever its line or place.
	// Left out when empty, so policies without any hash as before.
	BlockedApps []string `json:"blockedApps,omitempty"`
	// AppLimits are apps held to a speed, keyed like AppLines. Left out when
	// empty, as BlockedApps is.
	AppLimits   map[string]AppLimit `json:"appLimits,omitempty"`
	Combine     bool                `json:"combine"`
	AutoBalance bool                `json:"autoBalance,omitempty"`
	Shares      map[string]uint64   `json:"shares"`
	Lanes       map[string]string   `json:"lanes"`
	Blocked     []string            `json:"blocked"`
	IPv6        bool                `json:"ipv6"`
}

// AppLimit is one app's highest download and upload speed, in bytes per
// second, over all its connections and lines together; 0 is no limit.
type AppLimit struct {
	Down int64 `json:"down,omitempty"`
	Up   int64 `json:"up,omitempty"`
}

// MinAppLimit is the lowest limit: under it an app's connections time out.
const MinAppLimit = 10 << 10

type Revision struct {
	N      uint64 `json:"n"`
	Hash   string `json:"hash"`
	Config Config `json:"config"`
}
type Applied struct {
	N     uint64 `json:"n"`
	Hash  string `json:"hash"`
	Point uint64 `json:"point"`
}
type slice struct {
	lane, line string
	end        uint64
	last       bool
	weight     uint64
}
type Policy struct {
	config      Config
	revision    uint64
	blocked     map[string]bool
	blockedApps map[string]bool
	vpn         bool   // some line is a VPN
	beside      string // the first ordinary line, when every app follows a VPN
	proxyDNS    map[string]string
	slices      []slice
	turns       []string // see turnOrder
	total       uint64
	places      map[string]*places
	named       bool // some app has a place matched by site name
}
type Prediction struct {
	Line         string             `json:"line,omitempty"`
	Distribution map[string]float64 `json:"distribution,omitempty"`
	Blocked      bool               `json:"blocked,omitempty"`
}

func Hash(c Config) string {
	b, _ := json.Marshal(c)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func Compile(r Revision) (*Policy, error) {
	if r.N == 0 || r.Hash != Hash(r.Config) {
		return nil, errors.New("invalid revision number or hash")
	}
	b, _ := json.Marshal(r.Config)
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	if len(c.Lines) == 0 || len(c.Lines) > 255 {
		return nil, errors.New("need 1 to 255 lines")
	}
	ids := map[string]bool{}
	for _, l := range c.Lines {
		if l.ID == "" || len(l.ID) > 64 || ids[l.ID] {
			return nil, errors.New("invalid or duplicate line")
		}
		ids[l.ID] = true
	}
	p := &Policy{config: c, revision: r.N, blocked: map[string]bool{}}
	nonProxy := map[string]bool{}
	defaultDNS := ""
	fallbackDNS := ""
	for _, l := range c.Lines {
		if l.Proxy != nil {
			continue
		}
		nonProxy[l.ID] = true
		p.vpn = p.vpn || l.VPN
		if fallbackDNS == "" {
			fallbackDNS = l.ID
		}
		if !l.VPN && defaultDNS == "" {
			defaultDNS = l.ID
		}
	}
	if c.Lines[0].VPN {
		p.beside = defaultDNS
	}
	if defaultDNS == "" {
		defaultDNS = fallbackDNS
	}
	for _, l := range c.Lines {
		if l.Proxy == nil {
			continue
		}
		target := defaultDNS
		if l.Proxy.Carrier != "" && l.Proxy.Carrier != "local" && nonProxy[l.Proxy.Carrier] {
			target = l.Proxy.Carrier
		}
		if target != "" {
			if p.proxyDNS == nil {
				p.proxyDNS = map[string]string{}
			}
			p.proxyDNS[l.ID] = target
		}
	}
	canBlockMain := c.Lines[0].VPN || c.Lines[0].Proxy != nil
	for _, id := range c.Blocked {
		if !ids[id] || (id == c.Lines[0].ID && !canBlockMain) {
			return nil, errors.New("invalid blocked line")
		}
		p.blocked[id] = true
	}
	if c.Lanes == nil {
		c.Lanes = map[string]string{}
		p.config.Lanes = c.Lanes
	}
	for _, l := range c.Lines {
		if c.Lanes[l.ID] == "" {
			c.Lanes[l.ID] = l.ID
		}
		if !ids[c.Lanes[l.ID]] {
			return nil, errors.New("unknown lane target")
		}
	}
	for id, target := range c.Lanes {
		if !ids[id] || !ids[target] {
			return nil, errors.New("unknown lane")
		}
	}
	for app, id := range c.AppLines {
		if app == "" || len(app) > 512 || !ids[id] {
			return nil, errors.New("invalid app pin")
		}
	}
	for _, app := range c.BlockedApps {
		if app == "" || len(app) > 512 {
			return nil, errors.New("invalid blocked app")
		}
		if p.blockedApps == nil {
			p.blockedApps = map[string]bool{}
		}
		p.blockedApps[app] = true
	}
	for app, l := range c.AppLimits {
		if app == "" || len(app) > 512 || l == (AppLimit{}) || l.Down != 0 && l.Down < MinAppLimit || l.Up != 0 && l.Up < MinAppLimit {
			return nil, errors.New("invalid app limit")
		}
	}
	var err error
	if p.places, p.named, err = compilePlaces(c.Places, ids); err != nil {
		return nil, err
	}
	for id, w := range c.Shares {
		if !ids[id] || (w != 0 && p.blocked[id]) {
			return nil, errors.New("invalid sharing line")
		}
		total, carry := bits.Add64(p.total, w, 0)
		if carry != 0 {
			return nil, errors.New("share total overflows")
		}
		p.total = total
	}
	var cumulative uint64
	for _, l := range c.Lines {
		w := c.Shares[l.ID]
		if w == 0 {
			continue
		}
		cumulative += w
		s := slice{lane: l.ID, line: c.Lanes[l.ID], last: cumulative == p.total, weight: w}
		if !s.last {
			s.end, _ = bits.Div64(cumulative, 0, p.total)
		}
		p.slices = append(p.slices, s)
	}
	p.turns = turnOrder(p.slices, p.total)
	return p, nil
}

// maxTurns bounds turnOrder. Control's shares are twentieths, so their order
// repeats after 20 turns at most.
const maxTurns = 100

// turnOrder is the order in which one app's Shared connections take the lines.
// Each turn goes to the line furthest behind its share, so any few turns in a
// row are split as evenly as the shares allow, wherever an app starts.
func turnOrder(slices []slice, total uint64) []string {
	if total == 0 {
		return nil
	}
	divisor := total
	for _, s := range slices {
		for a := s.weight; a != 0; {
			divisor, a = a, divisor%a
		}
	}
	turns := make([]string, 0, min(total/divisor, maxTurns))
	taken := make([]float64, len(slices))
	for n := 1; n <= cap(turns); n++ {
		next, behind := 0, math.Inf(-1)
		for i, s := range slices {
			if d := float64(n)*float64(s.weight)/float64(total) - taken[i]; d > behind+1e-9 {
				next, behind = i, d
			}
		}
		taken[next]++
		turns = append(turns, slices[next].lane)
	}
	return turns
}

// FirstTurn is where the nth app to use Shared starts in the order of turns.
// Apps with a single connection are split by the shares too, instead of all
// starting on the same line.
func (p *Policy) FirstTurn(n uint64) uint64 {
	first, _ := bits.Mul64(n*Fibonacci, uint64(len(p.turns)))
	return first
}

// Turn returns the lane of an app's turn. The policy must be combining.
func (p *Policy) Turn(turn uint64) string { return p.turns[turn%uint64(len(p.turns))] }

// AppLimits returns the limited apps. The caller must not change it.
func (p *Policy) AppLimits() map[string]AppLimit { return p.config.AppLimits }

// ShareTarget is one open combining candidate resolved through Lanes.
type ShareTarget struct {
	Lane   string
	Line   string
	Weight uint64
}

func (p *Policy) AutoBalance() bool {
	return p.config.AutoBalance && p.config.Combine && p.total != 0
}

func (p *Policy) ShareTargets() []ShareTarget {
	if !p.config.Combine || p.total == 0 {
		return nil
	}
	out := make([]ShareTarget, 0, len(p.slices))
	for _, s := range p.slices {
		if p.blocked[s.lane] || p.blocked[s.line] {
			continue
		}
		out = append(out, ShareTarget{Lane: s.lane, Line: s.line, Weight: s.weight})
	}
	return out
}

func (p *Policy) Decide(owner platform.Owner, sourcePort uint16, ipv6 bool, k uint64) (flowapi.Decision, error) {
	d, _, err := p.DecideWith(owner, sourcePort, ipv6, Destination{}, k, nil)
	return d, err
}

// proxyDNSLane returns a non-blocked, non-proxy lane to carry DNS (port 53)
// when id is a proxy line. The UI promises that DNS lookups use this PC's
// normal connection; routing DNS through a proxy breaks HTTP/HTTPS/TCP-only
// proxies and loops hostname-configured proxies when onlyChosen is off.
func (p *Policy) proxyDNSLane(id string) (string, bool) {
	preferred, isProxy := p.proxyDNS[id]
	if !isProxy {
		return "", false
	}
	usable := func(lane string) bool {
		if lane == "" || p.blocked[lane] {
			return false
		}
		target := p.config.Lanes[lane]
		return target != "" && !p.blocked[target] && p.proxyDNS[target] == ""
	}
	if usable(preferred) {
		return preferred, true
	}
	for _, l := range p.config.Lines {
		if l.Proxy == nil && usable(l.ID) {
			return l.ID, true
		}
	}
	return "", false
}

// leftOut reports whether to is a part of the internet that the route list of
// the VPN every app follows leaves out on purpose. The VPN drops what goes
// there; without Net Switch it goes out next to the VPN.
func (p *Policy) leftOut(to Destination) bool {
	addr := to.AddrPort.Addr().Unmap()
	return slices.ContainsFunc(p.config.Lines[0].LeftOut, func(r netip.Prefix) bool { return r.Contains(addr) })
}

// DecideWith evaluates the policy identically to Decide, letting pick choose
// an unpinned flow's line when non-nil (it returns false to leave the choice
// to k) and returning whether the flow was admitted through combining (as
// opposed to an explicit pin or fallback).
// A place of the owner's app that fits to sends the flow to its line as a pin
// would; a flow that fits none is decided as if the app had no places. A
// blocked app's flows are refused before its pin or places are looked at.
func (p *Policy) DecideWith(owner platform.Owner, sourcePort uint16, ipv6 bool, to Destination, k uint64, pick func(k uint64) (lane string, ok bool)) (flowapi.Decision, bool, error) {
	if owner.AppID != "" && p.blockedApps[owner.AppID] {
		return flowapi.Decision{}, false, ErrAppBlocked
	}
	if ipv6 && !p.config.IPv6 && !owner.Tunnel {
		return flowapi.Decision{}, false, ErrIPv6
	}
	isDNS := to.AddrPort.IsValid() && to.AddrPort.Port() == 53
	lane := p.config.AppLines[owner.AppID]
	matchedPlace := false
	if s := p.places[owner.AppID]; s != nil && !owner.Ambiguous {
		if place, ok := s.match(to); ok {
			lane = place.Line
			matchedPlace = true
		}
	}
	if lane != "" {
		if isDNS {
			if dnsLane, ok := p.proxyDNSLane(lane); ok {
				lane = dnsLane
			}
		}
		if p.blocked[lane] {
			return flowapi.Decision{}, false, ErrBlocked
		}
	}
	combined := false
	if lane == "" {
		lane = p.config.Lines[0].ID
		// A VPN's own packets would go round if they went into it.
		if p.beside != "" && (owner.Tunnel || p.leftOut(to)) {
			lane = p.beside
		}
		if p.config.Combine && !owner.Ambiguous && sourcePort >= 1024 && p.total != 0 {
			if pick != nil {
				if chosen, ok := pick(k); ok {
					lane = chosen
					combined = true
				}
			}
			if !combined {
				position := k * Fibonacci
				for _, s := range p.slices {
					if s.last || position < s.end {
						lane = s.lane
						combined = true
						break
					}
				}
			}
		}
		if isDNS {
			if dnsLane, ok := p.proxyDNSLane(lane); ok {
				lane = dnsLane
				combined = false
			}
		}
	}
	// A used-up data cap closes a line that no other can replace, except the main
	// one: that would cut all internet. So would closing it to the VPN every app
	// follows.
	carries := owner.Tunnel && lane == p.beside
	if p.blocked[lane] && !carries {
		return flowapi.Decision{}, false, ErrBlocked
	}
	line, ok := p.config.Lanes[lane]
	if !ok {
		return flowapi.Decision{}, false, fmt.Errorf("no target for lane %s", lane)
	}
	if isDNS {
		if dnsLane, ok := p.proxyDNSLane(line); ok {
			lane = dnsLane
			line = p.config.Lanes[lane]
			combined = false
		}
	}
	if p.blocked[line] && !carries {
		return flowapi.Decision{}, false, ErrBlocked
	}
	return flowapi.Decision{Lane: lane, Line: line, Revision: p.revision, Place: matchedPlace}, combined, nil
}

func (p *Policy) Predict(app string) Prediction {
	if app != "" && p.blockedApps[app] {
		return Prediction{Blocked: true}
	}
	if lane := p.config.AppLines[app]; lane != "" {
		line := p.config.Lanes[lane]
		return Prediction{Line: line, Blocked: p.blocked[lane] || p.blocked[line]}
	}
	if p.config.Combine && p.total != 0 {
		d := map[string]float64{}
		for _, s := range p.slices {
			d[s.line] += float64(s.weight) / float64(p.total)
		}
		return Prediction{Distribution: d}
	}
	main := p.config.Lines[0].ID
	line := p.config.Lanes[main]
	return Prediction{Line: line, Blocked: p.blocked[main] || p.blocked[line]}
}
func (p *Policy) IPv6() bool { return p.config.IPv6 }

// HasVPN reports whether a line is a VPN, whose own packets may need IPv6 to
// reach their server while apps go without it.
func (p *Policy) HasVPN() bool { return p.vpn }

// Named reports whether any app has a place matched by site name. Without
// one, no connection waits for its first message.
func (p *Policy) Named() bool { return p.named }

// WantsName reports whether a flow of this owner could match a place by site
// name, so the engine should read the connection's first message before
// deciding its line. A cut-off app's flows are refused immediately without
// waiting for a first message.
func (p *Policy) WantsName(owner platform.Owner) bool {
	if owner.AppID != "" && p.blockedApps[owner.AppID] {
		return false
	}
	s := p.places[owner.AppID]
	return s != nil && len(s.names) > 0 && !owner.Ambiguous
}

func (p *Policy) HasLine(id string) bool { _, ok := p.config.Lanes[id]; return ok }

// Addresses shares the compiled policy's immutable address list with tickets.
func (p *Policy) Addresses(line string) []netip.Addr {
	for _, l := range p.config.Lines {
		if l.ID == line {
			return l.Addresses
		}
	}
	return nil
}
