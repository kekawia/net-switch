package control

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/kekawia/net-switch/internal/apps"
	js "github.com/kekawia/net-switch/internal/jsvalue"
)

func (c *Core) hiddenAppsLocked() []string {
	return slices.DeleteFunc(savedAppPaths(c.values["hiddenApps"]), func(path string) bool {
		return c.appKey(path) == "unknown" || strings.TrimSpace(path) == "" || strings.ContainsRune(path, 0)
	})
}

// Keep an app with any saved choice reachable even after it closes.
func (c *Core) listedAppsLocked(hidden []string) []apps.Row {
	var paths []string
	for _, a := range c.placesLocked() {
		paths = append(paths, a.Path)
	}
	paths = append(paths, c.blockedAppsLocked()...)
	for _, l := range c.limitsLocked() {
		paths = append(paths, l.Path)
	}
	pins := c.pinsLocked()
	rows := apps.MergeRowsWith(c.tracker.Snapshot(pins), c.outside, pins, c.pathRules())
	return apps.KeepRows(rows, append(paths, hidden...), c.pathRules())
}

// POST /api/app-hidden changes only the list. Save the selected row's own
// identity, never an arbitrary path supplied by the client or a shared key.
func (c *Core) setAppHidden(b map[string]any) error {
	path := js.Text(b["path"])
	hide, ok := b["hidden"].(bool)
	if !ok || strings.TrimSpace(path) == "" || strings.ContainsRune(path, 0) || c.appKey(path) == "unknown" {
		return bad("Choose an app, then try again.")
	}
	c.mu.Lock()
	identity, sandboxPath := c.appIdentityLocked(path)
	mine := c.sameAppLocked(path, identity)
	hidden := c.hiddenAppsLocked()
	was := slices.ContainsFunc(hidden, mine)
	if hide && !was && !sandboxPath {
		identity = ""
		for _, row := range c.listedAppsLocked(hidden) {
			target := row.Identity
			if target == "" {
				target = row.Path
			}
			if mine(target) {
				identity = target
				break
			}
		}
	}
	c.mu.Unlock()
	if hide && (identity == "" || sandboxPath) {
		return bad("Choose this app again from the list, then try again.")
	}
	if hide == was {
		return nil
	}
	if hide {
		hidden = append(hidden, identity)
	} else {
		hidden = slices.DeleteFunc(hidden, mine)
	}
	return c.save(map[string]any{"hiddenApps": appPathsChange(hidden)})
}

// DesktopConnected reopens failed display-only reads after the owner's session
// returns. Routing never depends on the availability of shell metadata.
func (c *Core) DesktopConnected() {
	// Do not wait for an in-flight desktop call here: the connecting desktop
	// cannot poll/complete that call until this handshake is acknowledged.
	c.installedSession.Add(1)
	c.mu.Lock()
	c.infoAttempted = map[string]bool{}
	c.mu.Unlock()
	if c.op.AutostartAllowed {
		c.op.Background(func() { c.RefreshAutostart(c.ctx) })
	}
}

func (c *Core) lookupInfo(paths []string) {
	c.mu.Lock()
	if c.ctx.Err() != nil {
		c.mu.Unlock()
		return
	}
	c.queueInfoLocked(paths)
	if c.infoRunning {
		c.mu.Unlock()
		return
	}
	count := min(25, len(c.infoPending))
	batch := append([]string{}, c.infoPending[:count]...)
	c.infoPending = c.infoPending[count:]
	for _, path := range batch {
		key := c.infoAttemptKey(path)
		c.infoAttempted[key] = true
		delete(c.infoQueued, key)
	}
	if len(batch) == 0 {
		c.mu.Unlock()
		return
	}
	c.infoRunning = true
	c.mu.Unlock()
	c.op.Background(func() {
		result, err := c.op.Platform.Call(c.ctx, "app-info", map[string]any{"paths": batch})
		c.mu.Lock()
		c.infoRunning = false
		if err != nil {
			c.mu.Unlock()
			c.log("could not read app names and icons: %v", err)
			c.lookupInfo(nil)
			return
		}
		for _, v := range array(result) {
			item := js.Object(v)
			target := js.Text(item["identity"])
			if target == "" {
				target = js.Text(item["path"])
			}
			if target != "" {
				c.info[c.appKey(target)] = item
			}
		}
		c.mu.Unlock()
		c.lookupInfo(nil)
	})
}
func (c *Core) queueInfoLocked(paths []string) {
	windows := c.pathRules().Separator == `\`
	for _, path := range paths {
		key := c.infoAttemptKey(path)
		app := c.appKey(path)
		if path == "" || (windows && strings.EqualFold(baseName(path), "svchost")) || c.infoAttempted[key] || c.infoQueued[key] || js.Truth(c.info[app]["icon"]) {
			continue
		}
		c.infoPending = append(c.infoPending, path)
		c.infoQueued[key] = true
	}
}
func (c *Core) InstalledApps(ctx context.Context) (any, error) {
	c.installedMu.Lock()
	session := c.installedSession.Load()
	if c.installedCached == nil || c.now() >= c.installedExpires || c.installedCachedSession != session {
		v, err := c.op.Platform.Call(ctx, "installed-apps", nil)
		if err != nil {
			c.installedMu.Unlock()
			return nil, err
		}
		list, ok := v.([]any)
		if !ok {
			c.installedMu.Unlock()
			return nil, fmt.Errorf("the installed-app worker returned no list")
		}
		c.installedCached = list
		c.installedCachedSession = session
		// Long enough for a burst of requests, too short to miss a program
		// somebody installs and then looks for.
		c.installedExpires = c.now() + 15000
	}
	b, err := js.Marshal(c.installedCached)
	c.installedMu.Unlock()
	if err != nil {
		return nil, err
	}
	v, err := js.Decode(b)
	if err != nil {
		return nil, err
	}
	paths := []string{}
	c.mu.Lock()
	for _, v := range array(v) {
		item := js.Object(v)
		target := js.Text(item["identity"])
		if target == "" {
			target = js.Text(item["path"])
		}
		paths = append(paths, target)
		item["hasIcon"] = js.Truth(c.info[c.appKey(target)]["icon"])
	}
	c.mu.Unlock()
	c.lookupInfo(paths)
	return v, nil
}
