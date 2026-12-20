package policy

import (
	"cmp"
	"errors"
	"net/netip"
	"slices"
	"strings"

	"github.com/kekawia/net-switch/internal/engine/sniff"
)

// Limits on places, so matching stays a few map lookups and short scans under
// the flow table's lock.
const (
	MaxPlacesPerApp = 50
	MaxPlaces       = 200
)

// Place sends an app's connections to one destination over another line.
// A place names where (a site, an address or a range), which ports, or both.
type Place struct {
	// Name is a site name, as sniff.CleanName leaves it. It covers the name
	// and every name under it: callofduty.com covers dl.callofduty.com.
	Name string `json:"name,omitempty"`
	// Prefix is an address (a full-length prefix) or a range.
	Prefix netip.Prefix `json:"prefix,omitzero"`
	// PortFrom and PortTo, when set, limit the place to those destination
	// ports, for TCP and UDP alike. Zero means every port.
	PortFrom uint16 `json:"portFrom,omitempty"`
	PortTo   uint16 `json:"portTo,omitempty"`
	Line     string `json:"line"`
}

func (p Place) hasPorts() bool { return p.PortFrom != 0 }

func (p Place) portWidth() int {
	if !p.hasPorts() {
		return 1 << 16
	}
	return int(p.PortTo) - int(p.PortFrom)
}

func (p Place) ports(port uint16) bool {
	return !p.hasPorts() || (port >= p.PortFrom && port <= p.PortTo)
}

// Matches reports whether p applies to destination to.
func (p Place) Matches(to Destination) bool {
	if !to.AddrPort.IsValid() || !p.ports(to.AddrPort.Port()) {
		return false
	}
	if p.Name != "" {
		for name := to.Name; name != ""; name = parentName(name) {
			if name == p.Name {
				return true
			}
		}
		return false
	}
	if p.Prefix.IsValid() {
		return p.Prefix.Contains(to.AddrPort.Addr().Unmap())
	}
	return p.hasPorts()
}

// Destination is where a connection goes: its address and port, and the site
// name the app sent first when the engine read it.
type Destination struct {
	AddrPort netip.AddrPort
	Name     string
}

// places is one app's places, compiled for matching. Each list is sorted so
// the first place that fits is the most specific one.
type places struct {
	addresses []Place            // full-length prefixes
	names     map[string][]Place // by name
	ranges    []Place            // narrowest first
	anywhere  []Place            // ports alone
}

// match finds the most specific place for a destination: an exact address,
// then the longest name, then the narrowest range, then ports alone; within
// one of those, a place with ports over one without, narrower ports first.
func (s *places) match(to Destination) (Place, bool) {
	addr, port := to.AddrPort.Addr().Unmap(), to.AddrPort.Port()
	if p, ok := firstPrefix(s.addresses, addr, port); ok {
		return p, true
	}
	for name := to.Name; name != ""; name = parentName(name) {
		if p, ok := firstPort(s.names[name], port); ok {
			return p, true
		}
	}
	if p, ok := firstPrefix(s.ranges, addr, port); ok {
		return p, true
	}
	return firstPort(s.anywhere, port)
}

func firstPrefix(list []Place, addr netip.Addr, port uint16) (Place, bool) {
	if !addr.IsValid() {
		return Place{}, false
	}
	for _, p := range list {
		if p.Prefix.Contains(addr) && p.ports(port) {
			return p, true
		}
	}
	return Place{}, false
}

func firstPort(list []Place, port uint16) (Place, bool) {
	for _, p := range list {
		if p.ports(port) {
			return p, true
		}
	}
	return Place{}, false
}

func parentName(name string) string {
	if i := strings.IndexByte(name, '.'); i >= 0 {
		return name[i+1:]
	}
	return ""
}

// byPorts orders places that share a where: ports before none, narrower first.
func byPorts(a, b Place) int {
	if a.hasPorts() != b.hasPorts() {
		if a.hasPorts() {
			return -1
		}
		return 1
	}
	return cmp.Compare(a.portWidth(), b.portWidth())
}

// compilePlaces checks every place and builds each app's lists. A place for a
// line the policy does not have is refused, like a pin to one.
func compilePlaces(byApp map[string][]Place, lines map[string]bool) (map[string]*places, bool, error) {
	if len(byApp) == 0 {
		return nil, false, nil
	}
	total := 0
	named := false
	out := make(map[string]*places, len(byApp))
	for app, list := range byApp {
		if app == "" || len(app) > 512 || len(list) == 0 || len(list) > MaxPlacesPerApp {
			return nil, false, errors.New("invalid app places")
		}
		if total += len(list); total > MaxPlaces {
			return nil, false, errors.New("too many places")
		}
		s := &places{}
		seen := map[Place]bool{}
		for _, p := range list {
			if err := CheckPlace(p, lines); err != nil {
				return nil, false, err
			}
			key := p
			key.Line = ""
			if seen[key] {
				return nil, false, errors.New("duplicate place")
			}
			seen[key] = true
			switch {
			case p.Name != "":
				if s.names == nil {
					s.names = map[string][]Place{}
				}
				s.names[p.Name] = append(s.names[p.Name], p)
				named = true
			case p.Prefix.IsSingleIP():
				s.addresses = append(s.addresses, p)
			case p.Prefix.IsValid():
				s.ranges = append(s.ranges, p)
			default:
				s.anywhere = append(s.anywhere, p)
			}
		}
		slices.SortStableFunc(s.addresses, byPorts)
		for _, l := range s.names {
			slices.SortStableFunc(l, byPorts)
		}
		slices.SortStableFunc(s.ranges, func(a, b Place) int {
			if c := cmp.Compare(b.Prefix.Bits(), a.Prefix.Bits()); c != 0 {
				return c
			}
			return byPorts(a, b)
		})
		slices.SortStableFunc(s.anywhere, byPorts)
		out[app] = s
	}
	return out, named, nil
}

// CheckPlace reports why the engine would refuse a place, or nil.
func CheckPlace(p Place, lines map[string]bool) error {
	if !lines[p.Line] {
		return errors.New("place on an unknown line")
	}
	if p.PortFrom == 0 && p.PortTo != 0 || p.PortFrom > p.PortTo {
		return errors.New("invalid place ports")
	}
	if p.Name != "" {
		if clean, ok := sniff.CleanName(p.Name); !ok || clean != p.Name || p.Prefix.IsValid() {
			return errors.New("invalid place name")
		}
		return nil
	}
	if p.Prefix.IsValid() {
		if p.Prefix != p.Prefix.Masked() || p.Prefix.Addr().Is4In6() || p.Prefix.Addr().Zone() != "" {
			return errors.New("invalid place address")
		}
		return nil
	}
	if !p.hasPorts() {
		return errors.New("empty place")
	}
	return nil
}
