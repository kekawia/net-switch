package control

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/kekawia/net-switch/internal/apps"
	"github.com/kekawia/net-switch/internal/control/engine"
	js "github.com/kekawia/net-switch/internal/jsvalue"
	"github.com/kekawia/net-switch/internal/platform"
	"github.com/kekawia/net-switch/internal/settings"
)

// pinFailbackSettleMS is how long a line that came back stays up before pinned
// apps whose connections failed over to another line are moved back onto it.
const pinFailbackSettleMS = 5000

// An app's line, and whether it may use the internet at all, are chosen with
// /api/app-line: {path, line} sends it over a line, {path, line: null} back to
// Shared, {path, block: true} cuts it off and {path, block: false} turns it
// back on. Picking a line or Shared also turns a cut-off app back on.
//
// While routing is on, a change takes effect on the app's open connections
// too: picking a line closes the ones on other lines, so the app opens them
// again where it now goes, and cutting it off closes them all.

func (c *Core) setAppLine(ctx context.Context, b map[string]any) error {
	path := js.Text(b["path"])
	if v, exists := b["block"]; exists {
		on, ok := v.(bool)
		if path == "" || !ok {
			return bad("Choose an app, then try again.")
		}
		return c.setAppBlocked(ctx, path, on)
	}
	id, ok := b["line"].(string)
	if path == "" || (!ok && b["line"] != nil) {
		return bad("Choose an app and a line, then try again.")
	}
	c.mu.Lock()
	items := c.itemsLocked()
	exists := id == "" && b["line"] == nil
	for _, l := range items {
		exists = exists || l.ID == id
	}
	identity, sandboxPath := c.appIdentityLocked(path)
	prevPinned := c.pinnedLineLocked(c.appKey(path), identity)
	combining := c.combineActiveLocked(c.op.Engine.Snapshot())
	prevHome, nextHome := prevPinned, id
	if !combining && len(items) > 0 {
		defaultHome := c.defaultHomeLineLocked(items)
		if prevHome == "" {
			prevHome = defaultHome
		}
		if nextHome == "" {
			nextHome = defaultHome
		}
	}
	lineChanged := prevHome != nextHome
	mine := c.sameAppLocked(path, identity)
	pins := apps.Pins{}
	for _, p := range c.pinsLocked() {
		if !mine(p.Path) {
			pins = append(pins, p)
		}
	}
	blocked, wasBlocked := c.blockedAppsWithoutLocked(mine)
	c.mu.Unlock()
	if !exists {
		return bad("That line isn’t there any more.")
	}
	if sandboxPath && b["line"] != nil {
		return bad("Choose this app again from the list so Net Switch pins the right sandboxed app.")
	}
	if b["line"] != nil {
		pins = append(pins, apps.Pin{Path: identity, LineID: id})
	}
	changes := map[string]any{"appLines": pins}
	if wasBlocked {
		changes["blockedApps"] = appPathsChange(blocked)
	}
	if err := c.save(changes); err != nil {
		return err
	}
	if err := c.ApplyPolicy(ctx); err != nil {
		return err
	}
	c.moveConnections(ctx, path, identity, lineChanged)
	if b["line"] == nil {
		// Its connections may all be on the line it had until now.
		c.mu.Lock()
		if key := c.trackedKeyLocked(path, identity); key != "" {
			c.spreads.chosen(key, c.now())
		}
		c.mu.Unlock()
	}
	return nil
}

func (c *Core) setAppBlocked(ctx context.Context, path string, on bool) error {
	c.mu.Lock()
	identity, sandboxPath := c.appIdentityLocked(path)
	blocked, was := c.blockedAppsWithoutLocked(c.sameAppLocked(path, identity))
	// Windows services and connections with no known app are shared by many
	// programs, Windows itself among them.
	allowed := c.describeLocked(path, "")["reconnectable"] == true
	c.mu.Unlock()
	if on && !allowed {
		return bad("This one can’t be cut off, because other programs share its connections.")
	}
	if on && sandboxPath {
		return bad("Choose this app again from the list so Net Switch cuts off the right sandboxed app.")
	}
	if on == was {
		return nil
	}
	if on {
		blocked = append(blocked, identity)
	}
	if err := c.save(map[string]any{"blockedApps": appPathsChange(blocked)}); err != nil {
		return err
	}
	if err := c.ApplyPolicy(ctx); err != nil {
		return err
	}
	if on {
		c.cutConnections(ctx, path, identity)
	}
	return nil
}

// sameAppLocked tells whether a saved path or identity names the app at path.
func (c *Core) sameAppLocked(path, identity string) func(string) bool {
	keys := map[string]bool{c.appKey(path): true, c.appKey(identity): true}
	return func(saved string) bool { return keys[c.appKey(saved)] }
}

// blockedAppsLocked returns the apps cut off from the internet, by the path or
// identity a pin to them uses, nil when there are none. A value the settings
// file damaged is read as none.
func (c *Core) blockedAppsLocked() []string {
	return savedAppPaths(c.values["blockedApps"])
}

// Both in-memory settings and settings read back from JSON can hold a list
// of app paths or sandbox identities. Return a copy callers can edit.
func savedAppPaths(value any) []string {
	var out []string
	switch v := value.(type) {
	case []string:
		for _, s := range v {
			if s != "" {
				out = append(out, s)
			}
		}
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

// blockedAppsWithoutLocked returns the saved cut-off apps other than the ones
// mine names, and whether mine named any.
func (c *Core) blockedAppsWithoutLocked(mine func(string) bool) ([]string, bool) {
	var others []string
	found := false
	for _, saved := range c.blockedAppsLocked() {
		if mine(saved) {
			found = true
		} else {
			others = append(others, saved)
		}
	}
	return others, found
}

// isBlockedLocked tells whether the app of a row is cut off.
func (c *Core) isBlockedLocked(key, identity string) bool {
	for _, saved := range c.blockedAppsLocked() {
		if k := c.appKey(saved); k == key || identity != "" && k == c.appKey(identity) {
			return true
		}
	}
	return false
}

// Leave empty lists out of settings.
func appPathsChange(list []string) any {
	if len(list) == 0 {
		return settings.Delete
	}
	return list
}

// trackedKeyLocked returns the key the app at path has among the apps with
// open connections, "" when it has none.
func (c *Core) trackedKeyLocked(path, identity string) string {
	rows := c.tracker.Snapshot(nil)
	for _, k := range []string{c.appKey(path), c.appKey(identity)} {
		for _, a := range rows {
			if a.Key == k {
				return k
			}
		}
		if c.outside.Get(k) != nil {
			return k
		}
	}
	return ""
}

func (c *Core) outsideTuplesLocked(ids []string) []platform.TCPSelector {
	tuples := []platform.TCPSelector{}
	for _, id := range ids {
		if t := apps.ParseOutsideID(id); t != nil {
			tuples = append(tuples, platform.TCPSelector{Tuple: *t, ProcessStarted: c.outsideStarts[id]})
		}
	}
	return tuples
}

// appMove is an app's open connections that are not where it now goes.
type appMove struct {
	key                string
	s                  engine.Snapshot
	routed             []string
	tuples             []platform.TCPSelector
	whole              string // the app's path or identity when the engine selects by app
	notLine            string // with whole: close only flows on lines other than this one
	startedBeforePoint uint64 // with whole+notLine: native apply-point cutoff
}

// pinnedLineLocked returns the line chosen for the app of a row, "" for Shared.
func (c *Core) pinnedLineLocked(key, identity string) string {
	line := ""
	isLinux := c.pathRules().Separator == "/"
	for _, p := range c.pinsLocked() {
		if c.appKey(p.Path) == key && !(isLinux && apps.PinNeedsReselection(p, identity)) {
			line = p.LineID
		}
	}
	return line
}

// selectMoveLocked picks the app's connections on lines it no longer uses:
// routed ones the engine admitted to another line and ones opened before
// routing. A Shared app keeps its routed connections, as any line may carry
// them. When atomic is true and the engine supports apply-point cutoffs, a
// single-line move without places uses App+NotLine so flows opened since the
// last poll are moved too. The text says why nothing can be moved.
func (c *Core) selectMoveLocked(key string, s engine.Snapshot, atomic, forceAtomic bool) (appMove, string) {
	move := appMove{key: key, s: s, routed: []string{}}
	path, identity := "", ""
	inTracker := false
	for _, a := range c.tracker.Snapshot(nil) {
		if a.Key == key {
			path, identity = a.Path, a.Identity
			inTracker = true
			break
		}
	}
	if path == "" {
		if a := c.outside.Get(key); a != nil {
			path, identity = a.Path, a.Identity
		}
	}
	if c.describeLocked(path, identity)["reconnectable"] != true {
		return move, "This one can’t be reconnected, because other programs share its connections."
	}
	pinned := c.pinnedLineLocked(key, identity)
	items := c.itemsLocked()
	home := pinned
	if home == "" && len(items) > 0 {
		home = c.defaultHomeLineLocked(items)
	}
	target := c.targetLocked(home, s)
	l := c.lanes[target]
	if target == "" || l == nil || l.health.Up == nil || !*l.health.Up {
		label := c.labelLocked(home)
		if label == "" {
			label = "Its line"
		}
		return move, label + " isn’t connected, so there’s nowhere to move it yet."
	}
	shared := pinned == "" && c.combineActiveLocked(s)
	outside := c.outside.IDsOf(key)
	if !shared {
		move.routed = c.tracker.ConnectionIDsOffLine(key, target)
		outside = c.outside.IDsOffLine(key, target)
		places := c.placeTargetsLocked(key, identity, s)
		if len(places) > 0 {
			for _, line := range places {
				outside = keepCommon(outside, c.outside.IDsOffLine(key, line))
			}
			// Native flows carry Lane and Place, so only flows that actually
			// matched a place rule stay on place lines while the app's other
			// connections move. Legacy/fake flows without Lane keep the
			// conservative line-wide filter.
			rules := c.pathRules()
			hasMetadata := false
			allHaveMetadata := true
			placeKeep := map[string]bool{}
			for _, conn := range c.routedConns {
				if conn.Key(rules) != key {
					continue
				}
				if conn.Lane == "" {
					allHaveMetadata = false
					continue
				}
				hasMetadata = true
				line := apps.ConnectionLine(&conn.Connection)
				if conn.Place && line != nil && slices.Contains(places, *line) {
					placeKeep[conn.ID] = true
				}
			}
			if hasMetadata && allHaveMetadata {
				filtered := make([]string, 0, len(move.routed))
				for _, id := range move.routed {
					if !placeKeep[id] {
						filtered = append(filtered, id)
					}
				}
				move.routed = filtered
			} else {
				for _, line := range places {
					move.routed = keepCommon(move.routed, c.tracker.ConnectionIDsOffLine(key, line))
				}
			}
			if atomic && s.AppliedPoint != 0 && hasMetadata && allHaveMetadata && (len(move.routed) > 0 || (forceAtomic && inTracker)) {
				app := identity
				if app == "" {
					app = path
				}
				if app != "" {
					move.whole = app
					move.notLine = target
					move.startedBeforePoint = s.AppliedPoint
					move.routed = nil
				}
			}
		} else if atomic && s.AppliedPoint != 0 && (len(move.routed) > 0 || (forceAtomic && inTracker)) {
			app := identity
			if app == "" {
				app = path
			}
			if app != "" {
				move.whole = app
				move.notLine = target
				move.startedBeforePoint = s.AppliedPoint
				move.routed = nil
			}
		}
	}
	move.tuples = c.outsideTuplesLocked(outside)
	return move, ""
}

// reconnect is the Reconnect of the 1.0.2 window, kept for the clients and
// recorded scenarios that still call /api/reconnect: it moves the app's
// connections, and says why when it can't.
func (c *Core) reconnect(ctx context.Context, key string) (map[string]any, error) {
	if key == "" {
		return nil, bad("Choose an app, then try again.")
	}
	s := c.op.Engine.Snapshot()
	if s.Status != "on" {
		return nil, bad("Turn routing on first.")
	}
	// Resolve any outstanding desired policy before selecting the old flows.
	// Reconnect itself changes no policy; its persisted cutoff is this selection.
	if err := c.ApplyPolicy(ctx); err != nil {
		return nil, err
	}
	s = c.op.Engine.Snapshot()
	c.mu.Lock()
	move, problem := c.selectMoveLocked(key, s, false, false)
	c.mu.Unlock()
	if problem != "" {
		return nil, bad(problem)
	}
	return c.closeAppConnections(ctx, move, "reconnect", "reconnect")
}

// moveConnections moves an app's connections after its line changed. It says
// nothing when it can't help: routing off, no connections, its line down, or
// connections other programs share. Those end by themselves.
func (c *Core) moveConnections(ctx context.Context, path, identity string, lineChanged bool) {
	s := c.op.Engine.Snapshot()
	if s.Status != "on" {
		return
	}
	c.mu.Lock()
	key := c.trackedKeyLocked(path, identity)
	var move appMove
	problem := "no connections"
	if key != "" {
		move, problem = c.selectMoveLocked(key, s, true, lineChanged)
	}
	c.mu.Unlock()
	if problem != "" || (len(move.routed) == 0 && move.whole == "" && len(move.tuples) == 0) {
		return
	}
	if _, err := c.closeAppConnections(ctx, move, "reconnect", "moved"); err != nil {
		c.log("could not move %s's connections: %v", key, err)
	}
}

// failbackMovesLocked returns moves for reconnectable pinned apps whose line
// came back up and has settled, while they still hold connections on another line.
func (c *Core) failbackMovesLocked(s engine.Snapshot, now int64) []appMove {
	if s.Status != "on" {
		return nil
	}
	ready := map[string]bool{}
	for _, item := range c.itemsLocked() {
		l := c.lanes[item.ID]
		if l == nil || l.failbackAt == nil || now < *l.failbackAt {
			continue
		}
		if l.health.Up == nil || !*l.health.Up || c.exhausted[item.ID] {
			l.failbackAt = nil
			continue
		}
		if c.targetLocked(item.ID, s) != item.ID || s.Policy.Lanes[item.ID] != item.ID {
			continue
		}
		l.failbackAt = nil
		ready[item.ID] = true
	}
	if len(ready) == 0 {
		return nil
	}
	type candidate struct{ key, path, identity string }
	seen := map[string]bool{}
	var candidates []candidate
	for _, a := range c.tracker.Snapshot(nil) {
		if !seen[a.Key] {
			seen[a.Key] = true
			candidates = append(candidates, candidate{a.Key, a.Path, a.Identity})
		}
	}
	for _, a := range c.outside.Entries() {
		if !seen[a.Key] {
			seen[a.Key] = true
			candidates = append(candidates, candidate{a.Key, a.Path, a.Identity})
		}
	}
	combining := c.combineActiveLocked(s)
	defaultHome := c.defaultHomeLineLocked(c.itemsLocked())
	rules := c.pathRules()
	var moves []appMove
	for _, cand := range candidates {
		home := c.pinnedLineLocked(cand.key, cand.identity)
		if home == "" && !combining {
			home = defaultHome
		}
		if ready[home] {
			move, problem := c.selectMoveLocked(cand.key, s, true, false)
			if problem == "" && (len(move.routed) > 0 || move.whole != "" || len(move.tuples) > 0) {
				moves = append(moves, move)
			}
		}
		if c.describeLocked(cand.path, cand.identity)["reconnectable"] != true {
			continue
		}
		var placeIDs []string
		for _, conn := range c.routedConns {
			if conn.Key(rules) != cand.key || !conn.Place || !ready[conn.Lane] {
				continue
			}
			if line := apps.ConnectionLine(&conn.Connection); line != nil && *line != conn.Lane {
				placeIDs = append(placeIDs, conn.ID)
			}
		}
		if len(placeIDs) > 0 {
			moves = append(moves, appMove{key: cand.key, s: s, routed: placeIDs})
		}
	}
	return moves
}

// moveActiveApps moves reconnectable active apps whose existing connections no
// longer match their target line (for example after turning Combine off,
// reordering lines, toggling strict/onlyChosen, or changing fallback). When
// restrictedLines names a line that just became chosen-only while Combine is
// still active, unpinned apps' non-place connections on that line close too.
func (c *Core) moveActiveApps(ctx context.Context, restrictedLines ...string) {
	s := c.op.Engine.Snapshot()
	if s.Status != "on" {
		return
	}
	c.mu.Lock()
	type candidate struct{ key, path, identity string }
	seen := map[string]bool{}
	var candidates []candidate
	for _, a := range c.tracker.Snapshot(nil) {
		if !seen[a.Key] {
			seen[a.Key] = true
			candidates = append(candidates, candidate{a.Key, a.Path, a.Identity})
		}
	}
	for _, a := range c.outside.Entries() {
		if !seen[a.Key] {
			seen[a.Key] = true
			candidates = append(candidates, candidate{a.Key, a.Path, a.Identity})
		}
	}
	combining := c.combineActiveLocked(s)
	restricted := map[string]bool{}
	for _, id := range restrictedLines {
		if id != "" {
			restricted[id] = true
		}
	}
	rules := c.pathRules()
	var moves []appMove
	for _, cand := range candidates {
		move, problem := c.selectMoveLocked(cand.key, s, true, false)
		if problem == "" && (len(move.routed) > 0 || move.whole != "" || len(move.tuples) > 0) {
			moves = append(moves, move)
			continue
		}
		if !combining || len(restricted) == 0 || c.pinnedLineLocked(cand.key, cand.identity) != "" {
			continue
		}
		if c.describeLocked(cand.path, cand.identity)["reconnectable"] != true {
			continue
		}
		places := c.placeTargetsLocked(cand.key, cand.identity, s)
		var routed []string
		for _, conn := range c.routedConns {
			if conn.Key(rules) != cand.key {
				continue
			}
			line := apps.ConnectionLine(&conn.Connection)
			if line == nil || !restricted[*line] {
				continue
			}
			if conn.Lane != "" {
				if conn.Place && slices.Contains(places, *line) {
					continue
				}
			} else if slices.Contains(places, *line) {
				continue
			}
			routed = append(routed, conn.ID)
		}
		var outsideIDs []string
		if out := c.outside.Get(cand.key); out != nil {
			for _, id := range out.IDs {
				if restricted[id.Line] && !slices.Contains(places, id.Line) {
					outsideIDs = append(outsideIDs, id.ID)
				}
			}
		}
		if len(routed) > 0 || len(outsideIDs) > 0 {
			moves = append(moves, appMove{key: cand.key, s: s, routed: routed, tuples: c.outsideTuplesLocked(outsideIDs)})
		}
	}
	c.mu.Unlock()
	for _, move := range moves {
		if _, err := c.closeAppConnections(ctx, move, "reconnect", "moved"); err != nil {
			c.log("could not move %s's connections: %v", move.key, err)
		}
	}
}

// closeRemovedLine closes routed flows still referencing a line that was just
// removed in ServiceMode so the engine stops retaining that line's routing state.
func (c *Core) closeRemovedLine(ctx context.Context, lineID, label string) {
	s := c.op.Engine.Snapshot()
	if s.Status != "on" || lineID == "" {
		return
	}
	c.mu.Lock()
	count := c.connections[lineID]
	var ids []string
	for _, conn := range c.routedConns {
		if id := apps.ConnectionLine(&conn.Connection); id != nil && *id == lineID {
			ids = append(ids, conn.ID)
		}
	}
	c.mu.Unlock()
	if count == 0 && len(ids) == 0 {
		return
	}
	request := engine.CloseRequest{
		Line:               lineID,
		Instance:           s.Instance,
		StartedBefore:      c.op.Clock.Now(),
		StartedBeforePoint: s.AppliedPoint,
		ConnectionIDs:      ids,
	}
	intent := closureIntent{ID: c.op.ID(), Revision: s.AppliedRevision, Purpose: "removed", Label: label, Request: request}
	intent.Request.OperationID = intent.ID
	c.applyMu.Lock()
	defer c.applyMu.Unlock()
	if err := c.saveIntent(intent); err != nil {
		c.log("could not close connections on removed line %s: %v", label, err)
		return
	}
	result, err := c.op.Engine.CloseFlows(ctx, intent.Request)
	if err != nil {
		c.log("could not finish closure: %v", c.retryClosure(intent, err))
		return
	}
	if result.Failed > 0 {
		c.log("could not finish closure: %v", c.retryClosure(intent, fmt.Errorf("%d connections could not be closed", result.Failed)))
		return
	}
	c.checkpoint("control-after-close-ack")
	if result.Closed > 0 {
		plural := ""
		if result.Closed != 1 {
			plural = "s"
		}
		c.log("%s was removed: closed %d connection%s still using it", label, result.Closed, plural)
	}
	if err := c.completeIntent(intent.ID); err != nil {
		c.log("removed line closure completed; its durable acknowledgement is pending: %v", err)
	}
}

// earlierWrongLineMovesLocked closes TCP connections opened before routing for
// reconnectable apps whose pre-routing line doesn't match their current choice
// (pinned to another line, or Shared while combining), so apps started before
// Net Switch or during an update gap move into routing automatically. Each
// connection is attempted once.
func (c *Core) earlierWrongLineMovesLocked(s engine.Snapshot, skip map[string]bool) []appMove {
	if s.Status != "on" {
		return nil
	}
	items := c.itemsLocked()
	if len(items) == 0 {
		return nil
	}
	combining := c.combineActiveLocked(s)
	var moves []appMove
	for _, a := range c.outside.Entries() {
		if skip[a.Key] || c.describeLocked(a.Path, a.Identity)["reconnectable"] != true {
			continue
		}
		pinned := c.pinnedLineLocked(a.Key, a.Identity)
		shared := pinned == "" && combining
		var target string
		var places []string
		if !shared {
			home := pinned
			if home == "" {
				home = c.defaultHomeLineLocked(items)
			}
			target = c.targetLocked(home, s)
			l := c.lanes[target]
			if target == "" || l == nil || l.health.Up == nil || !*l.health.Up || s.Policy.Lanes[home] != target {
				continue
			}
			places = c.placeTargetsLocked(a.Key, a.Identity, s)
		}
		var ids []string
		for _, id := range a.IDs {
			if !id.BeforeRouting || c.earlierClosed[id.ID] {
				continue
			}
			if !shared && (id.Line == target || slices.Contains(places, id.Line)) {
				continue
			}
			c.earlierClosed[id.ID] = true
			ids = append(ids, id.ID)
		}
		if len(ids) == 0 {
			continue
		}
		moves = append(moves, appMove{key: a.Key, s: s, tuples: c.outsideTuplesLocked(ids)})
	}
	return moves
}

// cutConnections closes every connection of an app just cut off: the engine's
// on every line, including ones opened since they were last listed, and the
// ones opened before routing.
func (c *Core) cutConnections(ctx context.Context, path, identity string) {
	s := c.op.Engine.Snapshot()
	if s.Status != "on" {
		return
	}
	c.mu.Lock()
	key := c.trackedKeyLocked(path, identity)
	move := appMove{key: key, s: s, whole: identity}
	if key != "" {
		move.tuples = c.outsideTuplesLocked(c.outside.IDsOf(key))
	} else {
		move.key = c.appKey(path)
	}
	c.mu.Unlock()
	if _, err := c.closeAppConnections(ctx, move, "block", "cut off"); err != nil {
		c.log("could not close %s's connections: %v", move.key, err)
	}
}

// closeEarlierLocked closes the connections that cut-off and limited apps
// opened before routing: those don't pass through Net Switch, so it can't
// refuse them or hold them to a speed. The app opens them again through it.
// Each is closed once: the list of them can be some seconds old.
func (c *Core) closeEarlierLocked(s engine.Snapshot) {
	held := map[string]bool{}
	for _, path := range c.blockedAppsLocked() {
		held[c.appKey(path)] = true
	}
	for _, l := range c.activeLimitsLocked() {
		held[c.appKey(l.Path)] = true
	}
	if len(held) == 0 {
		return
	}
	for _, a := range c.outside.Entries() {
		if !held[a.Key] && !(a.Identity != "" && held[c.appKey(a.Identity)]) {
			continue
		}
		// Windows services share theirs with Windows itself.
		if c.describeLocked(a.Path, a.Identity)["reconnectable"] != true {
			continue
		}
		var ids []string
		for _, id := range a.IDs {
			if id.BeforeRouting && !c.earlierClosed[id.ID] {
				c.earlierClosed[id.ID] = true
				ids = append(ids, id.ID)
			}
		}
		if len(ids) == 0 {
			continue
		}
		move := appMove{key: a.Key, s: s, tuples: c.outsideTuplesLocked(ids)}
		c.op.Background(func() {
			if _, err := c.closeAppConnections(c.ctx, move, "reconnect", "reopened"); err != nil {
				c.log("could not close %s's connections from before routing: %v", move.key, err)
			}
		})
	}
}

// closeAppConnections closes an app's routed connections through a saved
// closure intent, so a retry never closes ones it opened afterwards, then its
// connections from before routing through the system. verb names it in the log.
func (c *Core) closeAppConnections(ctx context.Context, move appMove, purpose, verb string) (map[string]any, error) {
	s := move.s
	name := "Reconnect"
	if purpose == "block" {
		name = "Cutting off"
	}
	closed, failed, gone := 0, 0, 0
	if len(move.routed) > 0 || move.whole != "" {
		// A move selects only the old flows the person saw. Retrying it must
		// never select the app's subsequently opened flows.
		request := engine.CloseRequest{
			Instance:           s.Instance,
			StartedBefore:      c.op.Clock.Now(),
			StartedBeforePoint: move.startedBeforePoint,
			ConnectionIDs:      move.routed,
			App:                move.whole,
			NotLine:            move.notLine,
		}
		intent := closureIntent{ID: c.op.ID(), Revision: s.AppliedRevision, Purpose: purpose, Label: move.key, Request: request}
		intent.Request.OperationID = intent.ID
		countOnError := len(move.routed)
		if countOnError == 0 {
			countOnError = 1
		}
		func() {
			c.applyMu.Lock()
			defer c.applyMu.Unlock()
			if err := c.saveIntent(intent); err != nil {
				failed += countOnError
				c.log("%s was not sent: %v", name, err)
				return
			}
			result, err := c.op.Engine.CloseFlows(ctx, intent.Request)
			if err != nil {
				failed += countOnError
				c.log("could not finish closure: %v", c.retryClosure(intent, err))
				return
			}
			closed += result.Closed
			failed += result.Failed
			gone += result.Gone
			if result.Failed == 0 {
				c.checkpoint("control-after-close-ack")
				if err := c.completeIntent(intent.ID); err != nil {
					c.log("%s completed; its durable acknowledgement is pending: %v", name, err)
				}
			} else {
				c.log("could not finish closure: %v", c.retryClosure(intent, fmt.Errorf("%d connections could not be closed", result.Failed)))
			}
		}()
	}
	// Reconnect always asked the system, even with nothing to close; a move
	// or cut-off asks only when the app has connections from before routing.
	if verb != "reconnect" && len(move.tuples) == 0 {
		c.log("%s %s: closed %d, failed %d, already gone %d", verb, move.key, closed, failed, gone)
		return map[string]any{"closed": closed, "failed": failed, "gone": gone}, nil
	}
	v, err := c.op.Platform.Call(ctx, "close-tcp", map[string]any{"connections": move.tuples})
	if err != nil {
		return nil, err
	}
	m := js.Object(v)
	closed += int(js.Number(m["closed"]))
	failed += int(js.Number(m["failed"]))
	gone += int(js.Number(m["gone"]))
	codes := []string{}
	for _, code := range array(m["codes"]) {
		codes = append(codes, fmt.Sprint(code))
	}
	c.log("%s %s: closed %d, failed %d (codes %s), already gone %d", verb, move.key, closed, failed, strings.Join(codes, ","), gone)
	out := map[string]any{"closed": closed, "failed": failed, "gone": gone}
	if reason := js.Text(m["reason"]); reason != "" {
		out["reason"] = reason
	}
	return out, nil
}

// appClosure tells whether a saved closure is one app's (a move or a cut-off)
// rather than a line's whose data ran out.
func appClosure(purpose string) bool { return purpose == "reconnect" || purpose == "block" }
