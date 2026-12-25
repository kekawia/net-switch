package control

import (
	"context"
	"testing"

	js "github.com/kekawia/net-switch/internal/jsvalue"
)

type reading = map[string]any

func cable(ip string, more ...reading) reading {
	a := reading{"alias": "Ethernet", "guid": "{ETH}", "description": "Intel I225-V", "status": "Up", "gateway": "192.0.2.254", "ipv4s": []any{ip}, "metric": float64(25), "routeMetric": float64(0)}
	for _, m := range more {
		for k, v := range m {
			a[k] = v
		}
	}
	return a
}

func vpnReading(alias, ip string, takesAll bool) reading {
	v := reading{"alias": alias, "guid": "{" + alias + "}", "status": "Up", "ipv4s": []any{ip}, "hasDefaultRoute": takesAll}
	if ip == "" {
		v["status"], v["ipv4s"] = "Down", []any{}
	}
	return v
}

// read hands Control one reading of the PC's connections. The platform lists a
// VPN with the other adapters and once more by itself.
func read(t *testing.T, c *Core, adapters []reading, vpns ...reading) {
	t.Helper()
	var all, routes, listed []any
	for _, a := range adapters {
		all = append(all, a)
		if ips := a["ipv4s"].([]any); js.Truth(a["gateway"]) && len(ips) != 0 {
			routes = append(routes, reading{"interfaceAddress": ips[0]})
		}
	}
	for _, v := range vpns {
		listed = append(listed, v)
		all = append(all, reading{"alias": v["alias"], "guid": v["guid"], "status": v["status"], "ipv4s": v["ipv4s"], "gateway": "0.0.0.0", "virtual": true})
	}
	if err := c.ApplyNetwork(context.Background(), reading{"readAt": float64(c.now()), "adapters": all, "defaultRoutes": routes, "vpnAdapters": listed}, c.generation, c.networkIssued.Add(1)); err != nil {
		t.Fatal(err)
	}
}

func lineNames(c *Core) []string {
	var out []string
	for _, l := range c.itemsLocked() {
		out = append(out, l.Label)
	}
	return out
}
