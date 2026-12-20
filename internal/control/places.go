package control

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/kekawia/net-switch/internal/apps"
	"github.com/kekawia/net-switch/internal/control/engine"
	"github.com/kekawia/net-switch/internal/engine/policy"
	"github.com/kekawia/net-switch/internal/engine/sniff"
	js "github.com/kekawia/net-switch/internal/jsvalue"
	"github.com/kekawia/net-switch/internal/settings"
)

// Places send some of an app's connections over another line: a site, an
// address or range, ports, or a site with ports. They are saved under
// "appPlaces", in the order they were added, and the key is left out while no
// app has any, so settings without places stay as they were.

const (
	placeWhereError = "Enter a site like callofduty.com, an address like 1.1.1.1, or a port."
	placePortError  = "Enter a port like 443, or a range like 27015-27030."
)

// placesLocked returns the saved places. A value the settings file damaged is
// read as no places; the engine translation filters single bad places again.
func (c *Core) placesLocked() []engine.AppPlaces {
	switch v := c.values["appPlaces"].(type) {
	case nil:
		return nil
	case []engine.AppPlaces:
		return append([]engine.AppPlaces(nil), v...)
	default:
		b, err := js.Marshal(v)
		var out []engine.AppPlaces
		if err != nil || json.Unmarshal(b, &out) != nil {
			return nil
		}
		return out
	}
}

// placesChange is the settings change that saves list: the key is removed when
// no app has a place left.
func placesChange(list []engine.AppPlaces) any {
	if len(list) == 0 {
		return settings.Delete
	}
	return list
}

// keepPlaces drops places whose line is not in lines, and apps left with none.
// It reports whether anything was dropped.
func keepPlaces(list []engine.AppPlaces, lines map[string]bool) ([]engine.AppPlaces, bool) {
	var out []engine.AppPlaces
	dropped := false
	for _, a := range list {
		var kept []policy.Place
		for _, p := range a.Places {
			if lines[p.Line] {
				kept = append(kept, p)
			} else {
				dropped = true
			}
		}
		if len(kept) > 0 && a.Path != "" {
			out = append(out, engine.AppPlaces{Path: a.Path, Places: kept})
		} else if a.Path != "" || len(a.Places) > 0 {
			dropped = true
		}
	}
	return out, dropped
}

// parsePlace reads a place the way a person types it: a site, an address, a
// range, a web address copied from a browser, or nothing, with a port or a
// port range beside it. The line is left for the caller.
func parsePlace(site, port string) (policy.Place, error) {
	var p policy.Place
	site, port = strings.TrimSpace(site), strings.TrimSpace(port)
	if strings.Contains(site, "://") {
		u, err := url.Parse(site)
		if err != nil || u.Hostname() == "" {
			return p, badField("site", placeWhereError)
		}
		site = u.Host
	}
	// A port written after the site or address counts when the port box is empty.
	host, after, hasPort := splitPort(site)
	if hasPort {
		if after == "" || port != "" && port != after {
			return p, badField("port", placePortError)
		}
		port = after
	}
	site = host
	if port != "" {
		from, to, ok := parsePorts(port)
		if !ok {
			return p, badField("port", placePortError)
		}
		p.PortFrom, p.PortTo = from, to
	}
	switch {
	case site == "":
		if port == "" {
			return p, badField("site", placeWhereError)
		}
	case strings.Contains(site, "/"):
		prefix, err := netip.ParsePrefix(site)
		if err != nil || prefix.Addr().Zone() != "" {
			return p, badField("site", placeWhereError)
		}
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return p, badField("site", placeWhereError)
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		p.Prefix = prefix.Masked()
	default:
		if addr, err := netip.ParseAddr(site); err == nil {
			if addr.Zone() != "" {
				return p, badField("site", placeWhereError)
			}
			addr = addr.Unmap()
			p.Prefix = netip.PrefixFrom(addr, addr.BitLen())
			break
		}
		name, ok := sniff.CleanName(strings.TrimPrefix(site, "*."))
		// A site name has a dot: "callofduty" alone is a typing slip.
		if !ok || !strings.Contains(name, ".") {
			return p, badField("site", placeWhereError)
		}
		p.Name = name
	}
	return p, nil
}

// splitPort separates "site:443", "1.2.3.4:443" and "[2001:db8::1]:443", and
// takes the brackets off "[2001:db8::1]".
func splitPort(site string) (string, string, bool) {
	if strings.HasPrefix(site, "[") {
		end := strings.Index(site, "]")
		switch {
		case end > 0 && strings.HasPrefix(site[end+1:], ":"):
			return site[1:end], site[end+2:], true
		case end == len(site)-1:
			return site[1:end], "", false
		}
		return site, "", false
	}
	if strings.Count(site, ":") != 1 {
		return site, "", false
	}
	host, port, _ := strings.Cut(site, ":")
	return host, port, true
}

func parsePorts(text string) (uint16, uint16, bool) {
	first, last, isRange := strings.Cut(text, "-")
	from, err := strconv.ParseUint(strings.TrimSpace(first), 10, 16)
	if err != nil || from == 0 {
		return 0, 0, false
	}
	to := from
	if isRange {
		if to, err = strconv.ParseUint(strings.TrimSpace(last), 10, 16); err != nil || to < from {
			return 0, 0, false
		}
	}
	return uint16(from), uint16(to), true
}

// placeText writes a place the way the window shows it and the person typed
// it: the site or address, and the port or port range.
func placeText(p policy.Place) (string, string) {
	site := p.Name
	if p.Prefix.IsValid() {
		site = p.Prefix.String()
		if p.Prefix.IsSingleIP() {
			site = p.Prefix.Addr().String()
		}
	}
	port := ""
	if p.PortFrom != 0 {
		port = strconv.Itoa(int(p.PortFrom))
		if p.PortTo != p.PortFrom {
			port += "-" + strconv.Itoa(int(p.PortTo))
		}
	}
	return site, port
}

func sameWhere(a, b policy.Place) bool {
	a.Line, b.Line = "", ""
	return a == b
}

// changePlaces adds a place to an app, moves it to another line, or removes
// it: {path, site, port, line} or {path, site, port, remove: true}.
func (c *Core) changePlaces(ctx context.Context, b map[string]any) error {
	path := js.Text(b["path"])
	remove := b["remove"] == true
	lineID := js.Text(b["line"])
	if path == "" || (!remove && lineID == "") {
		return bad("Choose an app and a line, then try again.")
	}
	place, err := parsePlace(js.Text(b["site"]), js.Text(b["port"]))
	if err != nil {
		return err
	}
	place.Line = lineID
	c.mu.Lock()
	known := false
	for _, l := range c.itemsLocked() {
		known = known || l.ID == lineID
	}
	identity, sandboxPath := c.appIdentityLocked(path)
	list := c.placesLocked()
	c.mu.Unlock()
	if !remove && !known {
		return bad("That line isn’t there any more.")
	}
	if sandboxPath && !remove {
		return bad("Choose this app again from the list so Net Switch finds the right sandboxed app.")
	}
	// Every saved entry for this app, under its path or its identity, becomes
	// one entry under the identity, in the order its places were added.
	var mine []policy.Place
	var others []engine.AppPlaces
	total := 0
	at := -1
	for _, a := range list {
		if c.appKey(a.Path) == c.appKey(path) || c.appKey(a.Path) == c.appKey(identity) {
			if at < 0 {
				at = len(others)
			}
			mine = append(mine, a.Places...)
			continue
		}
		others = append(others, a)
		total += len(a.Places)
	}
	found := -1
	for i, p := range mine {
		if sameWhere(p, place) {
			found = i
		}
	}
	switch {
	case remove && found < 0:
		return nil
	case remove:
		mine = append(mine[:found:found], mine[found+1:]...)
	case found >= 0:
		mine = append([]policy.Place(nil), mine...)
		mine[found] = place
	case len(mine) >= policy.MaxPlacesPerApp:
		return bad(fmt.Sprintf("An app can have up to %d places.", policy.MaxPlacesPerApp))
	case total+len(mine) >= policy.MaxPlaces:
		return bad(fmt.Sprintf("Net Switch can keep up to %d places for all apps together.", policy.MaxPlaces))
	default:
		mine = append(mine, place)
	}
	next := others
	if len(mine) > 0 {
		if at < 0 {
			at = len(others)
		}
		next = append(append(append([]engine.AppPlaces(nil), others[:at]...), engine.AppPlaces{Path: identity, Places: mine}), others[at:]...)
	}
	if err := c.save(map[string]any{"appPlaces": placesChange(next)}); err != nil {
		return err
	}
	if err := c.ApplyPolicy(ctx); err != nil {
		return err
	}
	c.movePlaceConnections(ctx, path, identity, place, remove)
	return nil
}

// movePlaceConnections closes existing routed flows of one app that match an
// added, changed, or removed place rule and are not on their new target line.
func (c *Core) movePlaceConnections(ctx context.Context, path, identity string, place policy.Place, remove bool) {
	s := c.op.Engine.Snapshot()
	if s.Status != "on" {
		return
	}
	c.mu.Lock()
	key := c.trackedKeyLocked(path, identity)
	if key == "" || c.describeLocked(path, identity)["reconnectable"] != true {
		c.mu.Unlock()
		return
	}
	combining := c.combineActiveLocked(s)
	pinned := c.pinnedLineLocked(key, identity)
	home := pinned
	if home == "" && !combining {
		home = c.defaultHomeLineLocked(c.itemsLocked())
	}
	wantLine := ""
	if !remove {
		wantLine = c.targetLocked(place.Line, s)
		if l := c.lanes[wantLine]; wantLine == "" || l == nil || l.health.Up == nil || !*l.health.Up {
			c.mu.Unlock()
			return
		}
	} else if home != "" {
		wantLine = c.targetLocked(home, s)
		if l := c.lanes[wantLine]; wantLine == "" || l == nil || l.health.Up == nil || !*l.health.Up {
			c.mu.Unlock()
			return
		}
	}
	rules := c.pathRules()
	var ids []string
	for _, conn := range c.routedConns {
		if conn.Key(rules) != key {
			continue
		}
		line := apps.ConnectionLine(&conn.Connection)
		if line == nil {
			continue
		}
		name := conn.Name
		if name == "" && conn.Host != "" {
			if _, err := netip.ParseAddr(conn.Host); err != nil {
				name = strings.ToLower(strings.TrimSuffix(conn.Host, "."))
			}
		}
		if !place.Matches(policy.Destination{AddrPort: conn.Destination, Name: name}) {
			continue
		}
		if remove {
			if wantLine == "" {
				if conn.Place {
					ids = append(ids, conn.ID)
				}
			} else if *line != wantLine {
				ids = append(ids, conn.ID)
			}
		} else if *line != wantLine {
			ids = append(ids, conn.ID)
		}
	}
	c.mu.Unlock()
	if len(ids) == 0 {
		return
	}
	if _, err := c.closeAppConnections(ctx, appMove{key: key, s: s, routed: ids}, "reconnect", "moved"); err != nil {
		c.log("could not move %s's connections: %v", key, err)
	}
}

// placesOfLocked returns the places saved for one app, by its key or its
// sandbox identity.
func (c *Core) placesOfLocked(key, identity string) []policy.Place {
	var out []policy.Place
	for _, a := range c.placesLocked() {
		if k := c.appKey(a.Path); k == key || identity != "" && k == c.appKey(identity) {
			out = append(out, a.Places...)
		}
	}
	return out
}

// appPlacesLocked returns the places saved for an app row, for the window.
func (c *Core) appPlacesLocked(key, identity string) []map[string]any {
	var out []map[string]any
	for _, p := range c.placesOfLocked(key, identity) {
		site, port := placeText(p)
		out = append(out, map[string]any{"site": site, "port": port, "line": p.Line})
	}
	return out
}

// placeTargetsLocked returns the lines an app's places send connections to
// right now, after failover.
func (c *Core) placeTargetsLocked(key, identity string, s engine.Snapshot) []string {
	var out []string
	for _, p := range c.placesOfLocked(key, identity) {
		if t := c.targetLocked(p.Line, s); t != "" && !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out
}

// keepCommon keeps the IDs of a that are also in b, in a's order.
func keepCommon(a, b []string) []string {
	out := []string{}
	for _, id := range a {
		if slices.Contains(b, id) {
			out = append(out, id)
		}
	}
	return out
}
