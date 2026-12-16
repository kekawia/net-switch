package control

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"slices"

	"github.com/kekawia/net-switch/internal/control/engine"
	"github.com/kekawia/net-switch/internal/engine/policy"
	js "github.com/kekawia/net-switch/internal/jsvalue"
	"github.com/kekawia/net-switch/internal/settings"
)

// An app's speed limit is changed with /api/app-limit: {path, down, up} sets
// it in bytes per second and turns it on, null being no limit that way and
// both null removing it; {path, on} turns it off and on again with the numbers
// it had. Limits are saved under "appLimits", and the key is left out while no
// app has one, so settings without limits stay as they were.

// maxAppLimit is past any line, so a slip of the keyboard is caught.
const maxAppLimit = 10 << 30

// limitsLocked returns the saved limits. A value the settings file damaged is
// read as no limits; the engine translation filters single bad ones again.
func (c *Core) limitsLocked() []engine.AppLimit {
	switch v := c.values["appLimits"].(type) {
	case nil:
		return nil
	case []engine.AppLimit:
		return append([]engine.AppLimit(nil), v...)
	default:
		b, err := js.Marshal(v)
		var out []engine.AppLimit
		if err != nil || json.Unmarshal(b, &out) != nil {
			return nil
		}
		return out
	}
}

// activeLimitsLocked returns the limits that are on.
func (c *Core) activeLimitsLocked() []engine.AppLimit {
	var out []engine.AppLimit
	for _, l := range c.limitsLocked() {
		if !l.Off {
			out = append(out, l)
		}
	}
	return out
}

// limitOfLocked returns the limit saved for an app row, nil for none.
func (c *Core) limitOfLocked(key, identity string) *engine.AppLimit {
	for _, l := range c.limitsLocked() {
		if k := c.appKey(l.Path); k == key || identity != "" && k == c.appKey(identity) {
			return &l
		}
	}
	return nil
}

func (c *Core) setAppLimit(ctx context.Context, b map[string]any) error {
	path := js.Text(b["path"])
	on, switching := b["on"].(bool)
	c.mu.Lock()
	identity, sandboxPath := c.appIdentityLocked(path)
	mine := c.sameAppLocked(path, identity)
	app := c.describeLocked(path, "")
	at, was := -1, engine.AppLimit{}
	var limits []engine.AppLimit
	for _, l := range c.limitsLocked() {
		if !mine(l.Path) {
			limits = append(limits, l)
		} else if at < 0 {
			at, was = len(limits), l
		}
	}
	c.mu.Unlock()
	// Connections with no known app can't be counted as one app's.
	if path == "" || app["switchable"] != true || b["on"] != nil && !switching {
		return bad("Choose an app, then try again.")
	}
	next := engine.AppLimit{Path: identity}
	if switching {
		if at < 0 {
			return bad("Enter a speed first, then try again.")
		}
		next.Down, next.Up, next.Off = was.Down, was.Up, !on
	} else {
		tooLow := "Use 10 KB/s or more."
		if app["reconnectable"] == true { // it has the button that cuts it off
			tooLow += fmt.Sprintf(" To stop %s completely, cut its internet access above.", app["name"])
		}
		for _, way := range []struct {
			name string
			to   *int64
		}{{"down", &next.Down}, {"up", &next.Up}} {
			rate, number := b[way.name].(float64)
			switch {
			case b[way.name] == nil:
			case !number:
				return badField(way.name, "Enter only a number, like 500.")
			case !(rate >= policy.MinAppLimit):
				return badField(way.name, tooLow)
			case rate > maxAppLimit:
				return badField(way.name, "No line is that fast. Leave it empty for no limit.")
			default:
				*way.to = int64(math.Round(rate))
			}
		}
	}
	remove := next.Down == 0 && next.Up == 0
	if sandboxPath && !remove && !next.Off {
		return bad("Choose this app again from the list so Net Switch limits the right sandboxed app.")
	}
	switch {
	case remove && at < 0:
		return nil
	case remove:
	case at < 0:
		limits = append(limits, next)
	default:
		limits = slices.Insert(limits, at, next)
	}
	var saved any = limits
	if len(limits) == 0 {
		saved = settings.Delete
	}
	if err := c.save(map[string]any{"appLimits": saved}); err != nil {
		return err
	}
	return c.ApplyPolicy(ctx)
}
