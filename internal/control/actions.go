package control

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"unicode/utf16"

	"github.com/kekawia/net-switch/internal/apps"
	"github.com/kekawia/net-switch/internal/engine/proxy"
	js "github.com/kekawia/net-switch/internal/jsvalue"
	"github.com/kekawia/net-switch/internal/lines"
	"github.com/kekawia/net-switch/internal/settings"
	"github.com/kekawia/net-switch/internal/windowsundo"
)

func (c *Core) Action(ctx context.Context, method, path string, b map[string]any) (any, error) {
	if method == "GET" {
		switch path {
		case "/api/ping":
			return map[string]any{"ok": true}, nil
		case "/api/state":
			return c.State(), nil
		case "/api/installed-apps":
			return c.InstalledApps(ctx)
		}
	}
	// Once a command is accepted, Node keeps processing it after the browser
	// disconnects. Queues, worker calls and policy applies share that lifetime.
	ctx = c.ctx
	if c.updateApplying() && path != "/api/quit" && path != "/api/update/apply" && !(path == "/api/routing" && !js.Truth(b["on"])) {
		return nil, bad("Wait for the update to finish, then try again.")
	}
	if strings.HasPrefix(path, "/api/update/") {
		return c.updateAction(ctx, path, b)
	}
	var err error
	switch path {
	case "/api/routing":
		err = c.SwitchRouting(ctx, js.Truth(b["on"]))
		if err != nil && steppedAside(c.op.Engine.Snapshot()) {
			err = nil // the state says which VPN's kill switch it waits for
		}
	case "/api/app-line":
		err = c.laneQueue.Do(ctx, func() error { return c.setAppLine(ctx, b) })
	case "/api/app-places":
		err = c.laneQueue.Do(ctx, func() error { return c.changePlaces(ctx, b) })
	case "/api/app-limit":
		err = c.laneQueue.Do(ctx, func() error { return c.setAppLimit(ctx, b) })
	case "/api/app-hidden":
		err = c.laneQueue.Do(ctx, func() error { return c.setAppHidden(b) })
	case "/api/combine":
		err = c.laneQueue.Do(ctx, func() error { return c.setCombine(ctx, b) })
	case "/api/lines/add", "/api/lines/remove", "/api/lines/order", "/api/lines/update":
		if path == "/api/lines/add" && b["test"] == true {
			return c.testProxyAction(ctx, b)
		}
		err = c.laneQueue.Do(ctx, func() error { return c.changeLines(ctx, path, b) })
	case "/api/reconnect":
		var result map[string]any
		err = c.laneQueue.Do(ctx, func() error { var e error; result, e = c.reconnect(ctx, js.Text(b["key"])); return e })
		if err == nil {
			result["state"] = c.State()
			return result, nil
		}
	case "/api/settings":
		err = c.changeSettings(ctx, b)
	case "/api/setup/cable-default", "/api/setup/keep-both", "/api/setup/undo":
		err = c.setupQueue.Do(ctx, func() error { return c.setup(ctx, path) })
	case "/api/quit":
		if err := c.Shutdown(c.ctx); err != nil {
			return nil, bad(err.Error())
		}
		return map[string]any{"ok": true}, nil
	default:
		return nil, routeError(method, path)
	}
	if err != nil {
		return nil, err
	}
	return c.State(), nil
}
func (c *Core) setCombine(ctx context.Context, b map[string]any) error {
	if v, exists := b["on"]; exists {
		if _, ok := v.(bool); !ok {
			return bad("Choose whether to combine the lines, then try again.")
		}
	}
	if v, exists := b["mode"]; exists && v != "auto" && v != "manual" {
		return bad("Choose Auto or Manual, then try again.")
	}
	weights := js.Object(b["weights"])
	if _, exists := b["weights"]; exists && weights == nil {
		return bad("Set how much each line takes, then try again.")
	}
	c.mu.Lock()
	items := c.itemsLocked()
	on := c.values["combine"]
	wasOn := on == true
	mode := c.values["combineMode"]
	c.mu.Unlock()
	if v, exists := b["on"]; exists {
		on = v
	}
	if v, exists := b["mode"]; exists {
		mode = v
	}
	for i, l := range items {
		if v, ok := weights[l.ID]; ok {
			n, isNumber := v.(float64)
			if !isNumber || math.IsNaN(n) || math.IsInf(n, 0) || n < 0 || n > 1000 {
				return bad("Set how much each line takes, then try again.")
			}
			items[i].Weight = n
		}
	}
	if on == true && len(lines.SharingLines(items, nil)) < 2 {
		return bad("Combining needs two lines that any app may use. Add a line, or let one take any app.")
	}
	if err := c.save(map[string]any{"lines": items, "combine": on, "combineMode": mode}); err != nil {
		return err
	}
	if err := c.ApplyPolicy(ctx); err != nil {
		return err
	}
	if !wasOn && on == true {
		c.mu.Lock()
		now := c.now()
		for _, a := range c.tracker.Snapshot(nil) {
			if c.pinnedLineLocked(a.Key, a.Identity) == "" {
				c.spreads.chosen(a.Key, now)
			}
		}
		c.mu.Unlock()
	} else if wasOn && on != true {
		c.moveActiveApps(ctx)
	}
	return nil
}
func (c *Core) changeLines(ctx context.Context, action string, b map[string]any) error {
	c.mu.Lock()
	items := c.itemsLocked()
	pins := append(apps.Pins{}, c.pinsLocked()...)
	places := c.placesLocked()
	adapters := c.adapters
	vpnAdapters := c.vpnAdapters
	removedVPNs := c.removedVPNsLocked()
	store := c.secrets
	combining := c.values["combine"] == true
	waiting := array(c.values["waitingApps"])
	c.mu.Unlock()
	id := js.Text(b["id"])
	index := -1
	for i, l := range items {
		if l.ID == id {
			index = i
		}
	}
	if action != "/api/lines/add" && action != "/api/lines/order" && index < 0 {
		return bad("That line isn’t there any more.")
	}
	clearWaiting := false
	addedID := ""
	note := ""
	extraChanges := map[string]any{}
	var deleteCredRef string
	syncCreds := false
	var removedID, removedLabel, restrictedLineID string
	var routingRuleChanged bool
	if action == "/api/lines/remove" && index >= 0 {
		removedID = items[index].ID
		removedLabel = items[index].Label
	}
	if action == "/api/lines/order" {
		routingRuleChanged = true
	}
	if action == "/api/lines/update" && index >= 0 {
		if v, exists := b["strict"]; exists {
			if val, ok := v.(bool); ok && val != items[index].Strict {
				routingRuleChanged = true
				if val {
					restrictedLineID = items[index].ID
				}
			}
		}
		if v, exists := b["onlyChosen"]; exists {
			if val, ok := v.(bool); ok && val != items[index].IsOnlyChosen() {
				routingRuleChanged = true
				if val {
					restrictedLineID = items[index].ID
				}
			}
		}
		if v, exists := b["fallback"]; exists {
			if val, ok := v.(bool); ok && val != items[index].AllowsFallback() {
				routingRuleChanged = true
			}
		}
	}
	switch action {
	case "/api/lines/add":
		if b["proxy"] != nil {
			if len(items) >= 8 {
				return bad("Net Switch can use up to 8 lines.")
			}
			newID := nextUniqueLineID(items, c.op.LineID)
			spec, username, password, _, clearAuth, err := parseProxyInput(b["proxy"], newID, items)
			if err != nil {
				return err
			}
			label, err := cleanLineLabel(b["label"], spec.Server, items)
			if err != nil {
				return err
			}
			fallback := false
			if fb, ok := b["fallback"].(bool); ok {
				fallback = fb
			}
			var capVal *lines.Cap
			if v, exists := b["cap"]; exists {
				capVal = lines.ValidCap(v)
				if v != nil && capVal == nil {
					return bad("Set the data cap as an amount per day or per month, then try again.")
				}
			}
			if !clearAuth && (username != "" || password != "") {
				if store == nil {
					return fmt.Errorf("proxy secret store is not configured")
				}
				ref := "proxy-" + newID
				rev, pErr := store.Put(ref, proxy.Credentials{Username: username, Password: password})
				if pErr != nil {
					return pErr
				}
				spec.CredentialsRef = ref
				spec.CredentialsRev = rev
				syncCreds = true
			}
			l := lines.Line{
				ID:         newID,
				Alias:      "proxy:" + newID,
				Label:      label,
				Metered:    b["metered"] == true,
				Cap:        capVal,
				Weight:     1,
				OnlyChosen: ptr(true),
				Fallback:   &fallback,
				Proxy:      spec,
			}
			addedID = l.ID
			note = fmt.Sprintf("added %s (%s)", l.Label, spec.Server)
			items = append(items, l)
			break
		}
		alias := js.Text(b["alias"])
		var vpnCandidate map[string]any
		for _, v := range vpnAdapters {
			if v["alias"] == alias && v["connected"] == true {
				vpnCandidate = v
				break
			}
		}
		if b["vpn"] == true || vpnCandidate != nil {
			if vpnCandidate == nil {
				for _, a := range adapters {
					if a["alias"] == alias && a["status"] == "Up" {
						vpnCandidate = a
						break
					}
				}
			}
			taken := false
			for _, l := range items {
				taken = taken || l.Alias == alias
			}
			if vpnCandidate == nil || taken {
				return bad("That VPN isn’t available. Check that it’s connected, then try again.")
			}
			if len(items) >= 8 {
				return bad("Net Switch can use up to 8 lines.")
			}
			newID := nextUniqueLineID(items, c.op.LineID)
			label, err := cleanLineLabel(b["label"], alias, items)
			if err != nil {
				return err
			}
			onlyChosen := !js.Truth(vpnCandidate["hasDefaultRoute"])
			if oc, ok := b["onlyChosen"].(bool); ok {
				onlyChosen = oc
			}
			fallback := false
			if fb, ok := b["fallback"].(bool); ok {
				fallback = fb
			}
			var guidPtr *string
			if g := js.Text(vpnCandidate["guid"]); g != "" {
				guidPtr = &g
			}
			l := lines.Line{
				ID:         newID,
				Alias:      alias,
				GUID:       guidPtr,
				Label:      label,
				Metered:    b["metered"] == true,
				Weight:     1,
				VPN:        true,
				OnlyChosen: &onlyChosen,
				Fallback:   &fallback,
			}
			if slices.Contains(removedVPNs, alias) {
				filtered := make([]string, 0, len(removedVPNs))
				for _, r := range removedVPNs {
					if r != alias {
						filtered = append(filtered, r)
					}
				}
				extraChanges["removedVpns"] = filtered
			}
			addedID = l.ID
			note = fmt.Sprintf("added %s (%s)", l.Label, l.Alias)
			items = append(items, l)
			break
		}
		var adapter map[string]any
		for _, a := range adapters {
			if a["alias"] == alias && a["connected"] == true {
				adapter = a
				break
			}
		}
		taken := false
		for _, l := range items {
			taken = taken || l.Alias == alias
		}
		if adapter == nil || (taken && c.op.Mode != "proxy") {
			return bad("That connection isn’t available. Check that it’s connected, then try again.")
		}
		if len(items) >= 8 {
			return bad("Net Switch can use up to 8 lines.")
		}
		l := lines.NewLine(adapter, items, c.op.LineID)
		addedID = l.ID
		note = fmt.Sprintf("added %s (%s)", l.Label, l.Alias)
		if len(items) > 0 && len(waiting) > 0 {
			pins = lines.PlaceWaitingApps(waiting, pins, l.ID)
			clearWaiting = true
		}
		items = append(items, l)
	case "/api/lines/remove":
		removed := items[index]
		note = fmt.Sprintf("removed %s (%s)", removed.Label, removed.Alias)
		if len(items) == 1 {
			return bad("Net Switch needs at least one line.")
		}
		remaining := append(append([]lines.Line{}, items[:index]...), items[index+1:]...)
		hasNonProxy := false
		needsNonLocalCarrier := false
		for _, rem := range remaining {
			if rem.Proxy == nil {
				hasNonProxy = true
			} else if rem.Proxy.Carrier != "local" {
				needsNonLocalCarrier = true
			}
		}
		if !hasNonProxy && needsNonLocalCarrier {
			return bad("Keep at least one connection before removing the line your proxy uses.")
		}
		for k := range remaining {
			if remaining[k].Proxy != nil && remaining[k].Proxy.Carrier == id {
				cp := *remaining[k].Proxy
				cp.Carrier = "main"
				remaining[k].Proxy = &cp
			}
		}
		items = remaining
		if removed.VPN && !slices.Contains(removedVPNs, removed.Alias) {
			extraChanges["removedVpns"] = append(removedVPNs, removed.Alias)
		}
		if removed.Proxy != nil && removed.Proxy.CredentialsRef != "" {
			deleteCredRef = removed.Proxy.CredentialsRef
			syncCreds = true
		}
		next := apps.Pins{}
		for _, p := range pins {
			if p.LineID != id {
				next = append(next, p)
			}
		}
		pins = next
		ids := map[string]bool{}
		for _, l := range items {
			ids[l.ID] = true
		}
		if kept, dropped := keepPlaces(places, ids); dropped {
			extraChanges["appPlaces"] = placesChange(kept)
		}
	case "/api/lines/order":
		ids, ok := b["ids"].([]any)
		if !ok || len(ids) != len(items) {
			return bad("The lines changed meanwhile. Try again.")
		}
		seen := map[string]bool{}
		next := []lines.Line{}
		for _, v := range ids {
			key := js.Text(v)
			if seen[key] {
				return bad("The lines changed meanwhile. Try again.")
			}
			found := false
			for _, l := range items {
				if l.ID == key {
					next = append(next, l)
					found = true
				}
			}
			if !found {
				return bad("The lines changed meanwhile. Try again.")
			}
			seen[key] = true
		}
		items = next
		names := make([]string, len(items))
		for i, line := range items {
			names[i] = line.Label
		}
		note = "line order: " + strings.Join(names, ", ")
	case "/api/lines/update":
		next := items[index]
		if v, ok := b["label"]; ok {
			label := js.Trim(js.Text(v))
			if label == "" || len(utf16.Encode([]rune(label))) > 40 {
				return bad("Give the line a name of up to 40 characters.")
			}
			next.Label = label
		}
		if v, exists := b["metered"]; exists {
			val, ok := v.(bool)
			if !ok {
				return bad("Choose whether this line costs data, then try again.")
			}
			next.Metered = val
		}
		if v, exists := b["strict"]; exists {
			val, ok := v.(bool)
			if !ok {
				return bad("Choose which apps may use this line, then try again.")
			}
			if next.IsVirtual() {
				return bad("Use Only chosen apps on VPN or proxy lines.")
			}
			if val && index == primaryPhysicalIndex(items) {
				return bad("The main line carries every app without a line of its own, so it can’t be kept to chosen apps.")
			}
			next.Strict = val
		}
		if v, exists := b["onlyChosen"]; exists {
			val, ok := v.(bool)
			if !ok {
				return bad("Choose which apps may use this line, then try again.")
			}
			if !next.IsVirtual() {
				return bad("Only VPN and proxy lines use Only apps I choose.")
			}
			next.OnlyChosen = &val
			if !val {
				for j := range items {
					if j != index && items[j].IsVirtual() {
						items[j].OnlyChosen = ptr(true)
					}
				}
			}
		}
		if v, exists := b["fallback"]; exists {
			val, ok := v.(bool)
			if !ok {
				return bad("Choose whether apps may fall back to other lines, then try again.")
			}
			next.Fallback = &val
		}
		if v, exists := b["proxy"]; exists {
			if next.Proxy == nil {
				return bad("Only proxy lines have proxy server settings.")
			}
			spec, username, password, keepPassword, clearAuth, err := parseProxyInput(v, next.ID, items)
			if err != nil {
				return err
			}
			oldRef := next.Proxy.CredentialsRef
			oldRev := next.Proxy.CredentialsRev
			switch {
			case clearAuth:
				if oldRef != "" {
					deleteCredRef = oldRef
					syncCreds = true
				}
			case username != "" || password != "":
				if store == nil {
					return fmt.Errorf("proxy secret store is not configured")
				}
				ref := oldRef
				if ref == "" {
					ref = "proxy-" + next.ID
				}
				if password == "" && keepPassword && oldRef != "" {
					saved, _, found, gErr := store.Get(oldRef)
					if gErr != nil {
						return gErr
					}
					if found {
						if username == saved.Username {
							spec.CredentialsRef = oldRef
							spec.CredentialsRev = oldRev
							break
						}
						password = saved.Password
					}
				}
				rev, pErr := store.Put(ref, proxy.Credentials{Username: username, Password: password})
				if pErr != nil {
					return pErr
				}
				spec.CredentialsRef = ref
				spec.CredentialsRev = rev
				syncCreds = true
			case keepPassword && oldRef != "":
				spec.CredentialsRef = oldRef
				spec.CredentialsRev = oldRev
			case oldRef != "":
				deleteCredRef = oldRef
				syncCreds = true
			}
			next.Proxy = spec
		}
		if v, exists := b["cap"]; exists {
			next.Cap = lines.ValidCap(v)
			if v != nil && next.Cap == nil {
				return bad("Set the data cap as an amount per day or per month, then try again.")
			}
		}
		items[index] = next
	}
	clearPrimaryPhysicalStrict(items)
	combining = combining && len(lines.SharingLines(items, nil)) >= 2
	remove := []string{}
	if clearWaiting {
		remove = append(remove, "waitingApps")
	}
	changes := map[string]any{"lines": items, "appLines": pins, "combine": combining}
	for k, v := range extraChanges {
		changes[k] = v
	}
	if err := c.saveWithAddedLine(changes, addedID, remove...); err != nil {
		return err
	}
	if deleteCredRef != "" && store != nil {
		if dErr := store.Delete(deleteCredRef); dErr != nil {
			c.log("could not delete proxy credentials %q: %v", deleteCredRef, dErr)
		}
	}
	if syncCreds {
		if sErr := c.syncEngineCredentials(ctx); sErr != nil {
			c.log("could not sync proxy credentials to engine: %v", sErr)
		}
	}
	c.mu.Lock()
	c.syncLanesLocked()
	c.mu.Unlock()
	if err := c.ApplyPolicy(ctx); err != nil {
		return err
	}
	if note != "" {
		c.log("%s", note)
	}
	if c.op.ServiceMode {
		if removedID != "" {
			c.closeRemovedLine(ctx, removedID, removedLabel)
			c.moveActiveApps(ctx)
		} else if routingRuleChanged {
			c.moveActiveApps(ctx, restrictedLineID)
		}
	} else if action == "/api/lines/update" && routingRuleChanged {
		c.moveActiveApps(ctx, restrictedLineID)
	}
	if c.op.ServiceMode && addedID != "" {
		c.scheduleProbes(ctx, nil)
	}
	if !c.op.ServiceMode && action != "/api/lines/update" && c.op.Engine.Snapshot().Status != "off" {
		return c.restart(ctx)
	}
	return nil
}
func (c *Core) changeSettings(ctx context.Context, b map[string]any) error {
	atStart := c.words("with Windows", "when you sign in")
	for _, key := range []string{"checkForUpdates", "autostart"} {
		if v, exists := b[key]; exists {
			if _, ok := v.(bool); !ok {
				if key == "autostart" {
					return bad("Choose whether Net Switch starts " + atStart + ", then try again.")
				}
				return bad("Choose whether to check for updates, then try again.")
			}
		}
	}
	changes := map[string]any{}
	if v, exists := b["probeTargets"]; exists {
		list, ok := v.([]any)
		valid := ok && len(list) > 0 && len(list) <= 4
		seen := map[string]bool{}
		targets := []string{}
		for _, v := range list {
			text := strings.TrimSpace(js.Text(v))
			addr, err := netip.ParseAddrPort(text)
			if err != nil || !addr.Addr().Is4() || addr.Port() == 0 {
				valid = false
			}
			if !seen[text] {
				targets = append(targets, text)
				seen[text] = true
			}
		}
		if !valid {
			return bad("Enter one to 4 test addresses as address:port, like 1.1.1.1:443.")
		}
		changes["probeTargets"] = targets
		// Preserve an explicit choice even when it equals the inherited Node
		// default pair. Save the marker and list in the same atomic document.
		changes["probeTargetsCustom"] = true
	}
	// The window's look: dark, light, or like Windows, which is what a
	// missing value means, so it is saved by removing the key.
	if v, exists := b["theme"]; exists {
		switch v {
		case "dark", "light":
			changes["theme"] = v
		case "system":
			changes["theme"] = settings.Delete
		default:
			return bad("Choose Dark, Light or " + c.words("Like Windows", "Like your system") + ", then try again.")
		}
	}
	if on, exists := b["autostart"]; exists {
		if !c.op.AutostartAllowed {
			return bad("Starting " + atStart + " needs Net Switch installed from its installer.")
		}
		if err := c.setupQueue.Do(ctx, func() error { _, err := c.op.Platform.Call(ctx, "autostart-set", map[string]any{"on": on}); return err }); err != nil {
			c.log("could not change starting %s to %v: %v", atStart, on, err)
			return bad(c.words("Windows didn’t accept the change.", "That didn’t work.") + " Try again in a moment.")
		}
		v, err := c.op.Platform.Call(ctx, "autostart", nil)
		if err != nil {
			c.log("could not read whether Net Switch starts %s: %v", atStart, err)
		} else {
			c.mu.Lock()
			c.autostart = v
			c.mu.Unlock()
		}
		word := "off"
		if on == true {
			word = "on"
		}
		c.log("starting %s is %s", atStart, word)
	}
	if v, exists := b["checkForUpdates"]; exists {
		changes["checkForUpdates"] = v
	}
	if err := c.save(changes); err != nil {
		return err
	}
	if changes["checkForUpdates"] == true {
		_, err := c.CheckUpdate(ctx, false)
		return err
	}
	if changes["checkForUpdates"] == false {
		c.mu.Lock()
		c.offer, c.lastCheck = nil, nil
		c.mu.Unlock()
	}
	return nil
}

// takeBackMetrics forgets a connection's undo record because the change it was
// made for failed. Windows sets IPv4 and IPv6 one after the other, so what may
// have changed already goes back first.
func (c *Core) takeBackMetrics(ctx context.Context, alias string, metrics map[string]any, aliases []string) error {
	if _, err := c.op.Platform.Call(ctx, "metrics-restore", map[string]any{"alias": alias, "metrics": metrics[alias]}); err != nil {
		return err // Something may still be changed, so Undo stays on offer.
	}
	delete(metrics, alias)
	_, err := c.op.Undo.Update(map[string]any{"metrics": windowsundo.MetricsJSON(metrics, aliases)})
	return err
}

// setup changes Windows' own settings and undoes that. The undo record is
// saved before the change, so a stop in between can't lose how Windows was set
// up, and taken back when the change fails, so there is nothing to undo then.
func (c *Core) setup(ctx context.Context, action string) error {
	if c.op.Undo == nil {
		return fmt.Errorf("Windows undo store not configured")
	}
	undo := c.op.Undo.Values()
	aliases := windowsundo.Aliases(c.op.Undo.RawValues()["metrics"])
	metrics := js.Object(undo["metrics"])
	policy := js.Object(undo["policy"])
	if metrics == nil {
		metrics = map[string]any{}
	}
	if policy == nil {
		policy = map[string]any{}
	}
	switch action {
	case "/api/setup/cable-default":
		c.mu.Lock()
		main, others := c.outrankingLocked()
		c.mu.Unlock()
		if main == nil || len(others) == 0 {
			return bad("Connect the main line and the others, then try again.")
		}
		for _, other := range others {
			alias := js.Text(other["alias"])
			recorded := len(array(metrics[alias])) == 0
			if recorded {
				before, err := c.op.Platform.Call(ctx, "metrics", map[string]any{"alias": alias})
				if err != nil {
					c.log("could not read %s's settings before changing them: %v", alias, err)
					return bad("Windows didn’t say how this connection is set up now, so Net Switch can’t change it safely. Try again in a moment.")
				}
				metrics[alias] = before
				if !slices.Contains(aliases, alias) {
					aliases = append(aliases, alias)
				}
				if _, err := c.op.Undo.Update(map[string]any{"metrics": windowsundo.MetricsJSON(metrics, aliases)}); err != nil {
					return err
				}
			}
			if _, err := c.op.Platform.Call(ctx, "metrics-set", map[string]any{"alias": alias, "before": metrics[alias], "metric": math.Max(100, metric(main)+50)}); err != nil {
				if recorded {
					err = errors.Join(err, c.takeBackMetrics(ctx, alias, metrics, aliases))
				}
				return err
			}
		}
	case "/api/setup/keep-both":
		_, changed := policy["value"]
		if !changed {
			before, err := c.op.Platform.Call(ctx, "policy", nil)
			if err != nil {
				c.log("could not read the Wi-Fi policy before changing it: %v", err)
				return bad("Windows didn’t say how this setting is now, so Net Switch can’t change it safely. Try again in a moment.")
			}
			policy["value"] = before
			if _, err := c.op.Undo.Update(map[string]any{"policy": policy}); err != nil {
				return err
			}
		}
		if _, err := c.op.Platform.Call(ctx, "policy-set", map[string]any{"value": float64(0)}); err != nil {
			if !changed {
				_, forgetErr := c.op.Undo.Update(map[string]any{"policy": map[string]any{}})
				err = errors.Join(err, forgetErr)
			}
			return err
		}
		c.refreshPolicy(ctx)
		return nil
	case "/api/setup/undo":
		failed := func(err error) error {
			c.log("undo failed: %v", err)
			return bad(fmt.Sprintf("Net Switch couldn’t undo the Windows changes: %v.", err))
		}
		if err := windowsundo.Validate(undo, aliases); err != nil {
			return failed(err)
		}
		unreachable := []string{}
		if v, ok := policy["value"]; ok {
			if _, err := c.op.Platform.Call(ctx, "policy-set", map[string]any{"value": v}); err != nil {
				return failed(err)
			}
			if _, err := c.op.Undo.Update(map[string]any{"policy": map[string]any{}}); err != nil {
				return failed(err)
			}
		}
		for _, alias := range aliases {
			record := metrics[alias]
			if len(array(record)) > 0 {
				if _, err := c.op.Platform.Call(ctx, "metrics-restore", map[string]any{"alias": alias, "metrics": record}); err != nil {
					unreachable = append(unreachable, alias)
					continue
				}
			}
			delete(metrics, alias)
			if _, err := c.op.Undo.Update(map[string]any{"metrics": windowsundo.MetricsJSON(metrics, aliases)}); err != nil {
				return failed(err)
			}
		}
		c.refreshPolicy(ctx)
		if err := c.RefreshAdapters(ctx); err != nil {
			return err
		}
		if len(unreachable) > 0 {
			return bad("Connect " + strings.Join(unreachable, " and ") + " again to finish undoing, then press Undo again.")
		}
		return nil
	}
	return c.RefreshAdapters(ctx)
}

func (c *Core) refreshPolicy(ctx context.Context) {
	if value, err := c.op.Platform.Call(ctx, "policy", nil); err == nil {
		c.mu.Lock()
		c.policy = value
		c.mu.Unlock()
	}
}
