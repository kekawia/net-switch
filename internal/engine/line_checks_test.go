package engine

import (
	"context"
	"testing"

	"github.com/kekawia/net-switch/internal/engine/flows"
	"github.com/kekawia/net-switch/internal/engine/platform"
	"github.com/kekawia/net-switch/internal/engine/policy"
)

type checkResult struct{ ok bool }

func (c *checkResult) Probe(context.Context, string, string) (platform.ProbeResult, error) {
	return platform.ProbeResult{OK: c.ok}, nil
}

// Auto balancing hears when Control's check of a line passes, and only then.
func TestPassedCheckClearsUnansweredDials(t *testing.T) {
	cfg := policy.Config{
		Lines:       []platform.Line{{ID: "cable", Interface: "Ethernet"}, {ID: "wifi", Interface: "Wi-Fi"}},
		Combine:     true,
		AutoBalance: true,
		Shares:      map[string]uint64{"cable": 500_000, "wifi": 500_000},
		Lanes:       map[string]string{"cable": "cable", "wifi": "wifi"},
	}
	table := flows.New(flows.Defaults(), nil)
	if _, err := table.Apply(policy.Revision{N: 1, Hash: policy.Hash(cfg), Config: cfg}); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		table.LineError("wifi", "torrents", context.DeadlineExceeded)
	}
	check := &checkResult{}
	prober := (&Engine{Table: table}).WrapProber(check)
	for _, c := range []struct {
		line string
		ok   bool
		want bool // dials still count
	}{{"wifi", false, true}, {"cable", true, true}, {"wifi", true, false}} {
		check.ok = c.ok
		if _, err := prober.Probe(context.Background(), c.line, ""); err != nil {
			t.Fatal(err)
		}
		if got := table.AutoBalanceStats()["wifi"].Faults; got > 0 != c.want {
			t.Fatalf("after a check of %s (passed %v) the Wi-Fi's dials count %v", c.line, c.ok, got)
		}
	}
}
