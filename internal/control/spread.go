package control

import (
	"maps"
	"math"
	"slices"
	"sort"
	"time"

	"github.com/kekawia/net-switch/internal/apps"
	"github.com/kekawia/net-switch/internal/control/engine"
)

// A connection gets its line when it opens and can't change it afterwards. A
// download on Shared that keeps its connections open can therefore stay on one
// line while another has nothing to do: after that other line dropped and came
// back, or after the app was on a line of its own. Then Net Switch closes a few
// of the download's connections, so the app opens them again on the free line.
//
// It looks for such a download at two moments only: when someone puts an app on
// Shared, and when a line that dropped works again. After a drop it looks only
// at apps that were using that line, and closes only connections opened since,
// because those apps have just shown that they open a closed connection again.
const (
	// spreadSettleMS: a line that came back must keep working this long first.
	spreadSettleMS = 30000
	// How long a download has to qualify, after a line came back and after
	// someone put the app on Shared.
	spreadBackMS   = 120000
	spreadChoiceMS = 60000
	// spreadLookMS: one look measures the traffic of this long.
	spreadLookMS = 3000
	// Few connections are closed at a time. Between two times the app gets a
	// moment to open them again.
	spreadAgainMS = 20000
	spreadTimes   = 3
	// spreadLatelyMS: an app seen on a line this recently was using it when it
	// dropped. Its connections can end a few seconds before the line counts as
	// down.
	spreadLatelyMS = 15000
	// spreadBusyBps: a connection that downloads at least this fast is part of
	// a download.
	spreadBusyBps = 16 * 1024
	// spreadFewest: without someone asking for it, only a download with this
	// many busy connections is touched.
	spreadFewest = 4
)

// spread is one app whose download Net Switch may spread over the lines again.
type spread struct {
	line        string          // the line that dropped; empty when someone chose Shared
	since       int64           // only connections opened from here on may be closed
	from, until int64           // when to look; both 0 while the line is down
	times       int             // how many times connections were closed
	left        int             // connections the app had left after the last time
	seen        map[string]bool // TCP connection IDs open when connections were last closed
}

// spreadLook is what had been downloaded when a look began.
type spreadLook struct {
	at    int64
	flows map[string]float64 // by connection
}

// spreadKey identifies one app waiting to spread onto one dropped line (or ""
// when someone chose Shared). Keying by line too keeps a blip on a second line
// from overwriting an app's pending spread onto the first.
type spreadKey struct {
	app  string
	line string
}

// spreads is what Net Switch remembers for this, forgotten when routing stops.
type spreads struct {
	apps   map[spreadKey]*spread
	lately map[string]map[string]int64 // when an app was last seen on a line, by line
	look   *spreadLook
}

func newSpreads() spreads {
	return spreads{apps: map[spreadKey]*spread{}, lately: map[string]map[string]int64{}}
}

// noteInUse remembers which apps used which line lately.
func (p *spreads) noteInUse(line, key string, now int64) {
	seen := p.lately[line]
	if seen == nil {
		seen = map[string]int64{}
		p.lately[line] = seen
	}
	seen[key] = now
}

// lineDropped remembers the apps that were using a line when it dropped. An app
// already waiting for the line keeps the time of the first drop.
func (p *spreads) lineDropped(line string, now int64) {
	for key, at := range p.lately[line] {
		k := spreadKey{key, line}
		if now-at <= spreadLatelyMS && p.apps[k] == nil {
			p.apps[k] = &spread{line: line, since: at}
		}
	}
	delete(p.lately, line)
	for k, w := range p.apps {
		if k.line == line {
			w.from, w.until = 0, 0
		}
	}
}

// lineBack lets the apps that were using a line spread onto it again.
func (p *spreads) lineBack(line string, now int64) {
	for k, w := range p.apps {
		if k.line == line {
			w.from = now + spreadSettleMS
			w.until = w.from + spreadBackMS
			w.times = 0
		}
	}
}

// chosen lets an app someone just put on Shared spread over the lines.
func (p *spreads) chosen(key string, now int64) {
	maps.DeleteFunc(p.apps, func(k spreadKey, _ *spread) bool { return k.app == key })
	p.apps[spreadKey{app: key}] = &spread{from: now, until: now + spreadChoiceMS}
}

// due returns the entries to look at now, and forgets those whose time is over.
func (p *spreads) due(now int64) []spreadKey {
	maps.DeleteFunc(p.apps, func(_ spreadKey, w *spread) bool { return w.from != 0 && now > w.until })
	keys := []spreadKey{}
	for k, w := range p.apps {
		if w.from != 0 && now >= w.from {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].app != keys[j].app {
			return keys[i].app < keys[j].app
		}
		return keys[i].line < keys[j].line
	})
	return keys
}

// spreadMovesLocked returns the connections to close now, so that a download
// uses the free lines too.
func (c *Core) spreadMovesLocked(conns []engine.Connection, s engine.Snapshot, now int64) []appMove {
	for i := range conns {
		if line := apps.ConnectionLine(&conns[i].Connection); line != nil && conns[i].TCP {
			c.spreads.noteInUse(*line, conns[i].Key(c.pathRules()), now)
		}
	}
	due := c.spreads.due(now)
	if len(due) == 0 {
		c.spreads.look = nil
		return nil
	}
	before := c.spreads.look
	if before != nil && now-before.at < spreadLookMS {
		return nil
	}
	c.spreads.look = c.spreadLookLocked(conns, now)
	if before == nil {
		return nil
	}
	seconds := float64(now-before.at) / 1000
	flows := spreadSpeeds(before.flows, c.spreads.look.flows, seconds)
	// Measure each line from routed internet traffic rather than raw adapter
	// counters, so local LAN file copies do not look like internet saturation
	// and proxy lines are measured the same way as physical and VPN lines.
	lines := map[string]float64{}
	for _, l := range c.itemsLocked() {
		lines[l.ID] = c.tracker.LineRate(l.ID).Down
	}
	routedByLine := map[string]float64{}
	for i := range conns {
		if line := apps.ConnectionLine(&conns[i].Connection); line != nil {
			routedByLine[*line] += flows[conns[i].ID]
		}
	}
	for id, speed := range routedByLine {
		lines[id] = max(lines[id], speed)
	}
	moves := []appMove{}
	moved := map[string]bool{}
	for _, k := range due {
		if moved[k.app] {
			continue
		}
		w := c.spreads.apps[k]
		if w == nil {
			continue
		}
		ids, open, openIDs := c.spreadOneLocked(k, w, conns, flows, lines, s)
		if len(ids) == 0 {
			continue
		}
		moved[k.app] = true
		moves = append(moves, appMove{key: k.app, s: s, routed: ids})
		w.times++
		w.left = open - len(ids)
		w.seen = openIDs
		w.from = now + spreadAgainMS
		w.until = max(w.until, w.from+spreadChoiceMS)
	}
	return moves
}

// spreadLookLocked reads what every connection has downloaded so far.
func (c *Core) spreadLookLocked(conns []engine.Connection, now int64) *spreadLook {
	look := &spreadLook{at: now, flows: map[string]float64{}}
	for i := range conns {
		look.flows[conns[i].ID] = conns[i].Download
	}
	return look
}

// spreadSpeeds returns the bytes a second between two readings.
func spreadSpeeds(before, after map[string]float64, seconds float64) map[string]float64 {
	speeds := map[string]float64{}
	for id, bytes := range after {
		if was, ok := before[id]; ok {
			speeds[id] = math.Max(0, bytes-was) / seconds
		}
	}
	return speeds
}

// spreadOneLocked picks the connections of one app to close now, none when its
// download doesn't qualify (yet), and counts the TCP connections it has open.
// It forgets an app that nothing more can be done for.
func (c *Core) spreadOneLocked(k spreadKey, w *spread, conns []engine.Connection, flows, lines map[string]float64, s engine.Snapshot) ([]string, int, map[string]bool) {
	key := k.app
	path, identity, open := "", "", 0
	openIDs := map[string]bool{}
	hasNew := false
	busy, carried := map[string][]*engine.Connection{}, map[string]float64{}
	for i := range conns {
		v := &conns[i]
		line := apps.ConnectionLine(&v.Connection)
		if line == nil || !v.TCP || v.Key(c.pathRules()) != key {
			continue
		}
		open++
		openIDs[v.ID] = true
		if w.seen != nil && !w.seen[v.ID] {
			hasNew = true
		}
		path = v.Metadata.ProcessPath
		if apps.SandboxIdentity(v.AppID) {
			identity = v.AppID
		}
		if flows[v.ID] >= spreadBusyBps {
			busy[*line] = append(busy[*line], v)
			carried[*line] += flows[v.ID]
		}
	}
	if open == 0 || !c.combineActiveLocked(s) {
		return nil, open, openIDs
	}
	reopened := w.times == 0 || open > w.left || hasNew
	if !reopened || w.times == spreadTimes || c.pinnedLineLocked(key, identity) != "" ||
		c.describeLocked(path, identity)["reconnectable"] != true {
		delete(c.spreads.apps, k)
		return nil, open, openIDs
	}
	full := ""
	for line, speed := range carried {
		if full == "" || speed > carried[full] || speed == carried[full] && line < full {
			full = line
		}
	}
	if full == "" || lines[full] < c.usage.Peaks[full]/2 {
		return nil, open, openIDs
	}
	// An app held to a speed that one line can carry gains nothing.
	if l := c.limitOfLocked(key, identity); l != nil && !l.Off && l.Down > 0 && float64(l.Down) <= lines[full] {
		return nil, open, openIDs
	}
	// Connections on a line the app's places use may be to those places, where
	// they belong.
	if slices.Contains(c.placeTargetsLocked(key, identity, s), full) {
		return nil, open, openIDs
	}
	if w.line != "" && len(busy[full]) < spreadFewest {
		return nil, open, openIDs
	}
	// The free lines should carry this many of them. Half of that fills a line
	// that has nothing else to do, and interrupts less.
	should := float64(len(busy[full])) * c.freeShareLocked(full, lines, s)
	if should < 1 {
		return nil, open, openIDs
	}
	old := slices.DeleteFunc(busy[full], func(v *engine.Connection) bool {
		start, err := time.Parse(time.RFC3339Nano, v.Start)
		return err != nil || start.UnixMilli() < w.since
	})
	// Those that have downloaded the least lose the least.
	sort.SliceStable(old, func(i, j int) bool { return old[i].Download < old[j].Download })
	ids := []string{}
	for _, v := range old[:min(len(old), int(math.Ceil(should/2)))] {
		ids = append(ids, v.ID)
	}
	return ids, open, openIDs
}

// freeShareLocked returns the part of all connections that the lines with
// almost nothing to do should carry while full carries a download.
func (c *Core) freeShareLocked(full string, lines map[string]float64, s engine.Snapshot) float64 {
	all, free := 0.0, 0.0
	for _, share := range s.Policy.Shares {
		all += share.Value
		if share.ID == full || share.Value <= 0 || c.targetLocked(share.ID, s) != share.ID {
			continue
		}
		most := c.usage.Peaks[share.ID]
		if most <= 0 {
			most = lines[full]
		}
		if carries, known := lines[share.ID]; known && carries < most/4 {
			free += share.Value
		}
	}
	return free / all
}
