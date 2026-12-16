package flows

import (
	"net/netip"
	"testing"

	"github.com/kekawia/net-switch/internal/engine/flowapi"
	"github.com/kekawia/net-switch/internal/engine/limit"
	"github.com/kekawia/net-switch/internal/engine/platform"
	"github.com/kekawia/net-switch/internal/engine/policy"
)

func TestLimitsFollowThePolicy(t *testing.T) {
	f := table(t, Defaults())
	n := uint64(1)
	apply := func(limits map[string]policy.AppLimit) {
		t.Helper()
		n++
		r := revision(n)
		r.Config.AppLimits = limits
		r.Hash = policy.Hash(r.Config)
		if _, err := f.Apply(r); err != nil {
			t.Fatal(err)
		}
	}
	open, other := admit(t, f, "tcp", "steam"), admit(t, f, "tcp", "other")
	if flowapi.LimitOf(open) != nil {
		t.Fatal("limited before any limit")
	}

	// A download already under way is held from the moment the limit is set,
	// together with the app's new connections.
	apply(map[string]policy.AppLimit{"steam": {Down: 1 << 20}})
	held := flowapi.LimitOf(open)
	if held == nil || flowapi.LimitOf(admit(t, f, "udp", "steam")) != held {
		t.Fatal("the app's connections don't share one limit")
	}
	if flowapi.LimitOf(other) != nil || flowapi.LimitOf(admit(t, f, "tcp", "other")) != nil {
		t.Fatal("another app is limited")
	}
	down, up := held.Way(false), held.Way(true)
	if down.Load() == limit.Most || up.Load() != limit.Most {
		t.Fatalf("a download limit: %d down, %d up at a time", down.Load(), up.Load())
	}

	slow := down.Load()
	apply(map[string]policy.AppLimit{"steam": {Down: 2 << 20, Up: 50 << 10}})
	if flowapi.LimitOf(open) != held || down.Load() <= slow || up.Load() == limit.Most {
		t.Fatal("a changed limit didn't reach the open connection")
	}

	apply(nil)
	if down.Load() != limit.Most || up.Load() != limit.Most {
		t.Fatal("a removed limit still holds")
	}
	apply(map[string]policy.AppLimit{"steam": {Up: 50 << 10}})
	if flowapi.LimitOf(open) != held || up.Load() == limit.Most {
		t.Fatal("a limit set again didn't reach the open connection")
	}
	f.Unload()
	if up.Load() != limit.Most {
		t.Fatal("a limit outlived the policy")
	}
}

// Windows looks up every app's site names from the process that also runs
// Windows Update, and connections of no known app can't be one app's.
func TestLimitsLeaveNameLookupsAndUnknownApps(t *testing.T) {
	f := table(t, Defaults())
	r := revision(2)
	r.Config.AppLimits = map[string]policy.AppLimit{"svchost": {Down: 100 << 10}}
	r.Hash = policy.Hash(r.Config)
	if _, err := f.Apply(r); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		app     string
		port    uint16
		limited bool
	}{{"svchost", 443, true}, {"svchost", 53, false}, {"", 443, false}} {
		x, err := f.Begin("udp", platform.Tuple{Source: tuple.Source, Destination: netip.AddrPortFrom(tuple.Destination.Addr(), tc.port)})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := x.Resolve(platform.Owner{AppID: tc.app}); err != nil {
			t.Fatal(err)
		}
		if got := flowapi.LimitOf(x) != nil; got != tc.limited {
			t.Errorf("app %q port %d: limited %v, want %v", tc.app, tc.port, got, tc.limited)
		}
	}
}
