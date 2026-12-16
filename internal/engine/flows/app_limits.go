package flows

import (
	"github.com/kekawia/net-switch/internal/engine/limit"
	"github.com/kekawia/net-switch/internal/engine/policy"
)

// lookupPort carries name lookups. Windows asks them for every app from the
// same process as Windows Update, so holding that one back must not slow each
// site the PC opens.
const lookupPort = 53

// Limit is the app's allowances, nil while it never had a limit.
func (f *ticket) Limit() *limit.App { return f.limit.Load() }

func (t *Table) attachLimitLocked(f *ticket) {
	if a := t.appLimits[f.record.Owner.AppID]; a != nil && f.record.Destination.Port() != lookupPort {
		f.limit.Store(a)
	}
}

// addLimitsLocked gives each newly limited app its allowances, and hands them
// to the connections it already has open.
func (t *Table) addLimitsLocked(limits map[string]policy.AppLimit) {
	added := false
	for app := range limits {
		if t.appLimits[app] == nil {
			t.appLimits[app] = &limit.App{}
			added = true
		}
	}
	if !added {
		return
	}
	for _, f := range t.flows {
		if f.resolved {
			t.attachLimitLocked(f)
		}
	}
}

// setLimits applies the limits' numbers. It runs under applyMu, which alone
// guards appLimits against changes, and outside mu: a limit that rises or goes
// away calls the connections that were waiting on it.
func (t *Table) setLimits(limits map[string]policy.AppLimit) {
	for app, a := range t.appLimits {
		l := limits[app]
		a.Way(false).Set(l.Down)
		a.Way(true).Set(l.Up)
	}
}
