package control

import (
	"context"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/kekawia/net-switch/internal/control/engine"
)

var destinationLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func resolveDestination(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() == "" {
		return []netip.Addr{ip.Unmap()}, nil
	}
	if len(host) > 253 || !strings.Contains(host, ".") {
		return nil, bad("Enter a hostname or an IP address.")
	}
	for _, label := range strings.Split(host, ".") {
		if !destinationLabel.MatchString(label) {
			return nil, bad("Enter a hostname without a URL path or port.")
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host+".")
	if err != nil || len(ips) == 0 {
		return nil, bad("Could not resolve the destination hostname.")
	}
	for i := range ips {
		ips[i] = ips[i].Unmap()
	}
	slices.SortFunc(ips, netip.Addr.Compare)
	return slices.Compact(ips), nil
}

func (c *Core) setDestination(ctx context.Context, raw any) error {
	c.destinationLock.Lock()
	defer c.destinationLock.Unlock()
	var rule *engine.DestinationRule
	if raw != nil {
		m, _ := raw.(map[string]any)
		app, _ := m["app"].(string)
		line, _ := m["line"].(string)
		host, _ := m["host"].(string)
		host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
		if strings.TrimSpace(app) == "" || len(app) > 1024 || line == "" {
			return bad("Choose an app and a line.")
		}
		c.mu.Lock()
		known := false
		for _, item := range c.itemsLocked() {
			if item.ID == line {
				known = true
				break
			}
		}
		c.mu.Unlock()
		if !known {
			return bad("Choose an available line.")
		}
		ips, err := resolveDestination(ctx, host)
		if err != nil {
			return err
		}
		rule = &engine.DestinationRule{App: app, Line: line, Addresses: ips}
		raw = map[string]any{"app": app, "line": line, "host": host}
	}
	if err := c.save(map[string]any{"destination": raw}); err != nil {
		return err
	}
	c.mu.Lock()
	c.destination = rule
	c.destinationRefresh = time.Now().Add(time.Minute)
	c.mu.Unlock()
	return c.ApplyPolicy(ctx)
}

// Poll refreshes CDN addresses outside the flow-admission lock. The next
// policy application uses the replacement snapshot. Existing flows stay put.
func (c *Core) refreshDestination(ctx context.Context) {
	if !c.destinationLock.TryLock() {
		return
	}
	defer c.destinationLock.Unlock()
	c.mu.Lock()
	m, _ := c.values["destination"].(map[string]any)
	if m == nil || time.Now().Before(c.destinationRefresh) {
		c.mu.Unlock()
		return
	}
	app, _ := m["app"].(string)
	line, _ := m["line"].(string)
	host, _ := m["host"].(string)
	c.destinationRefresh = time.Now().Add(time.Minute)
	c.mu.Unlock()
	ips, err := resolveDestination(ctx, host)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		c.destination = nil
		return
	}
	c.destination = &engine.DestinationRule{App: app, Line: line, Addresses: ips}
}
