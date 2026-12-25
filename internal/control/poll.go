package control

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/kekawia/net-switch/internal/apps"
	"github.com/kekawia/net-switch/internal/control/engine"
	js "github.com/kekawia/net-switch/internal/jsvalue"
	"github.com/kekawia/net-switch/internal/linehealth"
	"github.com/kekawia/net-switch/internal/lines"
	"github.com/kekawia/net-switch/internal/updates"
	"github.com/kekawia/net-switch/internal/usage"
)

func (c *Core) Poll(ctx context.Context) error {
	s := c.op.Engine.Snapshot()
	c.mu.Lock()
	c.pollSequence++
	c.statusLocked(s)
	c.syncLanesLocked()
	now := c.now()
	items := c.itemsLocked()
	c.sampleLinesLocked(s)
	c.tellBlockedLocked(s)
	// Data caps count the whole adapter (c.meters); top speeds for Auto shares
	// and download spreading come from sustained routed internet traffic below,
	// so local LAN file copies cannot inflate them.
	c.usage.Ingest(items, func(l lines.Line) *usage.Counter {
		m, ok := c.meters[l.Alias]
		if !ok || now-m.at > 5000 {
			return nil
		}
		return &m.counter
	}, nil, now)
	before := c.exhausted
	c.exhausted = c.usage.Exhausted(items, now)
	for _, l := range items {
		if c.exhausted[l.ID] && !before[l.ID] {
			c.noteLocked("exhausted", l.ID, l.Label+" has used its data cap. "+c.capEffectLocked(l.ID, s.Status == "on"))
			c.closePending[l.ID] = true
			c.log("%s reached its data cap", l.Label)
		} else if !c.exhausted[l.ID] && before[l.ID] {
			c.noteLocked("cap-reset", l.ID, l.Label+" can be used again: its data cap has reset.")
			delete(c.closePending, l.ID)
			if ln := c.lanes[l.ID]; ln != nil && ln.health.Up != nil && *ln.health.Up {
				ln.failbackAt = ptr(now + pinFailbackSettleMS)
			}
			c.log("%s's data cap reset", l.Label)
		}
	}
	if now-c.outsideAt > 5000 {
		c.outside.Reset()
	}
	gen := c.generation
	if s.Status != "on" {
		c.uploads = nil
		c.prevConnDown = nil
		c.prevConnDownAt = 0
		c.routedConns = nil
		for id, l := range c.lanes {
			l.peakCount = 0
			c.usage.NotePeak(id, nil, now)
		}
		c.mu.Unlock()
		return nil
	}
	c.mu.Unlock()
	// Routing decisions never wait for the statistics endpoint. Closure intents
	// carry the acknowledged apply point, so reads after it cannot close new flows.
	policyErr := c.laneQueue.Do(ctx, func() error { return c.closeExhausted(ctx, nil, gen) })
	if policyErr != nil {
		c.log("could not apply routing policy or finish closures: %v", policyErr)
	}
	connections, err := c.op.Engine.Connections(ctx)
	if err != nil {
		c.mu.Lock()
		if gen == c.generation {
			c.monitorFailures++
			if c.monitorFailures == 3 {
				c.tracker.Reset()
				c.uploads = nil
				c.prevConnDown = nil
				c.prevConnDownAt = 0
				c.routedConns = nil
				for id, l := range c.lanes {
					l.peakCount = 0
					c.usage.NotePeak(id, nil, now)
				}
				c.log("speed readings stopped: the engine is not answering")
			}
		}
		c.mu.Unlock()
		c.scheduleProbes(ctx, nil)
		return nil
	}
	c.mu.Lock()
	if gen != c.generation {
		c.mu.Unlock()
		return nil
	}
	c.monitorFailures = 0
	c.routedConns = connections
	c.connections = map[string]int{}
	routed := []apps.Connection{}
	for _, v := range connections {
		routed = append(routed, v.Connection)
		if line := apps.ConnectionLine(&v.Connection); line != nil {
			c.connections[*line]++
		}
	}
	c.tracker.Ingest(routed, now)
	uploading := c.uploadingLocked(connections, now)
	for id, l := range c.lanes {
		r := c.tracker.LineRate(id)
		uploadBusy := uploading[id] >= lineUploadBusyBps
		if r.Down >= lineBusyBps || uploadBusy {
			l.busyAt = ptr(now)
		}
		if uploadBusy {
			l.uploadBusyAt = ptr(now)
		}
		l.peakWindow[l.peakNext] = r.Down
		l.peakNext = (l.peakNext + 1) % len(l.peakWindow)
		if l.peakCount < len(l.peakWindow) {
			l.peakCount++
		}
		sustained := 0.0
		if l.peakCount == len(l.peakWindow) {
			sustained = min(l.peakWindow[0], l.peakWindow[1], l.peakWindow[2])
		}
		c.usage.NotePeak(id, &sustained, now)
	}
	s = c.op.Engine.Snapshot()
	spreading := c.spreadMovesLocked(connections, s, now)
	failbacks := c.failbackMovesLocked(s, now)
	failbackKeys := map[string]bool{}
	for _, move := range failbacks {
		failbackKeys[move.key] = true
	}
	earlier := c.earlierWrongLineMovesLocked(s, failbackKeys)
	needUDPStats := hasProxyLines(items)
	c.mu.Unlock()
	for _, move := range failbacks {
		if _, err := c.closeAppConnections(ctx, move, "reconnect", "moved back"); err != nil {
			c.log("could not move %s's connections back: %v", move.key, err)
		}
	}
	for _, move := range earlier {
		if _, err := c.closeAppConnections(ctx, move, "reconnect", "reopened"); err != nil {
			c.log("could not close %s's connections from before routing: %v", move.key, err)
		}
	}
	for _, move := range spreading {
		if _, err := c.closeAppConnections(ctx, move, "reconnect", "spread"); err != nil {
			c.log("could not spread %s's connections: %v", move.key, err)
		}
	}
	if needUDPStats {
		if pe, ok := c.op.Engine.(engine.ProxyRuntime); ok {
			if udpSummary, uErr := pe.ReadUnsupportedUDP(ctx); uErr == nil {
				c.mu.Lock()
				if gen == c.generation {
					c.unsupportedUDP = udpSummary
				}
				c.mu.Unlock()
			}
		}
	}
	rules := c.pathRules()
	paths := []string{}
	for _, connection := range connections {
		if rules.Separator == "/" && apps.SandboxIdentity(connection.AppID) {
			paths = append(paths, connection.AppID)
		} else if connection.Metadata.ProcessPath != "" {
			paths = append(paths, connection.Metadata.ProcessPath)
		}
	}
	c.lookupInfo(paths)
	if err := c.laneQueue.Do(ctx, func() error { return c.finishClosures(ctx, gen) }); err != nil {
		c.log("could not finish closure intents: %v", err)
	}
	c.scheduleProbes(ctx, connections)
	c.scheduleTotals(ctx, gen)
	return nil
}

func (c *Core) sampleLinesLocked(s engine.Snapshot) {
	c.sampleSelectedLinesLocked(s, "")
}

// A live add must initialise its new lane without resampling accumulated
// health on unrelated lines between their normal poll deadlines.
func (c *Core) sampleSelectedLinesLocked(s engine.Snapshot, only string) {
	if only == "" {
		c.initialSampled = true
	}
	now := c.now()
	items := c.itemsLocked()
	for _, item := range items {
		if only != "" && item.ID != only {
			continue
		}
		l := c.lanes[item.ID]
		l.sampled = true
		address := false
		route := false
		if item.IsVirtual() {
			address, route = c.virtualPrerequisiteLocked(item, items)
			if item.VPN && !address && l.health.AddressMisses < linehealth.AddressMissesToFail-1 {
				l.health.AddressMisses = linehealth.AddressMissesToFail - 1
			}
		} else {
			for _, a := range c.adapters {
				if a["alias"] != item.Alias {
					continue
				}
				ips := array(a["ipv4s"])
				address = len(ips) > 0
				for _, ip := range ips {
					for _, r := range c.routes {
						if ip == r["interfaceAddress"] {
							route = true
						}
					}
				}
			}
		}
		before := l.health.Up
		recoveredBefore := l.health.RecoveredAt
		up := l.health.Check(address, now, c.canTestLocked(item.ID, s))
		if recoveredBefore != l.health.RecoveredAt {
			l.probeAt = nil
			l.routeReadAt = nil
			l.busyAt = nil
			l.uploadBusyAt = nil
			l.offlineAt = nil
			delete(c.evidence, item.ID)
		}
		// Node samples health before its background route read completes. Count
		// each native snapshot once, with the same five-second read spacing.
		if item.IsVirtual() {
			if address {
				l.health.NoteRoute(ptr(route), now)
				l.routeReadAt = ptr(now)
			}
		} else if address && now-c.routesAt <= 30000 &&
			c.routesSequence > l.routeSequence &&
			(l.routeReadAt == nil || now < *l.routeReadAt || now-*l.routeReadAt >= linehealth.RouteReadEveryMS) {
			l.health.NoteRoute(ptr(route), c.routesAt)
			l.routeReadAt = ptr(now)
			l.routeSequence = c.routesSequence
		}
		if before != nil && up != nil && *before != *up {
			// A VPN or proxy line that would block its apps speaks up when it does:
			// tellBlockedLocked.
			tell := !item.IsVirtual() || item.AllowsFallback() && c.appsUseLocked(item, items)
			if *up {
				l.closedForOutage = false
				c.log("%s is up again", item.Label)
				if tell {
					c.noteLocked("up", item.ID, item.Label+" is back.")
				}
				c.spreads.lineBack(item.ID, now)
				l.failbackAt = ptr(now + pinFailbackSettleMS)
			} else {
				l.failbackAt = nil
				l.closedForOutage = false
				c.spreads.lineDropped(item.ID, now)
				c.log("%s is down (%s)", item.Label, *l.health.Reason)
				reason := "it doesn’t work right now"
				if l.health.Reason != nil {
					switch *l.health.Reason {
					case "no address":
						reason = "it isn’t connected"
					case "no default route":
						reason = c.words("Windows", "your PC") + " has no internet route through it"
					case "no internet":
						reason = "it doesn’t reach the internet"
					}
				}
				if tell {
					c.noteLocked("down", item.ID, item.Label+" is down: "+reason+".")
				}
			}
		}
	}
}
func (c *Core) closeExhausted(ctx context.Context, connections []engine.Connection, gen uint64) error {
	pending, err := c.pendingClosures()
	if err != nil {
		return err
	}
	c.mu.Lock()
	if gen != c.generation {
		c.mu.Unlock()
		return nil
	}
	s := c.op.Engine.Snapshot()
	p := c.policyLocked()
	if !p.Combine {
		p.Shares = append(lines.Shares{}, s.Policy.Shares...)
	}
	intents := append([]closureIntent{}, pending...)
	for _, line := range c.itemsLocked() {
		if c.closePending[line.ID] {
			if closureNeeded(p, line.ID) {
				period := float64(0)
				if used := c.usage.Used(line.ID); used != nil {
					period = used.PeriodStart
				}
				existing := false
				for _, intent := range pending {
					if intent.Purpose == "" && intent.Request.Line == line.ID && intent.Request.Instance == s.Instance && intent.PeriodStart == period {
						existing = true
						break
					}
				}
				if !existing {
					var ids []string
					if connections != nil {
						ids = []string{}
					}
					for _, v := range connections {
						if id := apps.ConnectionLine(&v.Connection); id != nil && *id == line.ID {
							ids = append(ids, v.ID)
						}
					}
					id := c.op.ID()
					intents = append(intents, closureIntent{ID: id, PeriodStart: period, Request: engine.CloseRequest{OperationID: id, Line: line.ID, Instance: s.Instance, ConnectionIDs: ids}})
				}
			} else if len(p.Lines) < 2 || p.Lines[0].ID == line.ID {
				delete(c.closePending, line.ID)
			}
			continue
		}
		l := c.lanes[line.ID]
		if l == nil || l.health.Up == nil || *l.health.Up || l.health.Reason == nil {
			continue
		}
		if *l.health.Reason != "no internet" && *l.health.Reason != "no default route" {
			continue
		}
		if !closureNeeded(p, line.ID) {
			// No other line works, so apps keep opening connections on this one.
			// Those must close too once another line takes over.
			l.closedForOutage = false
			continue
		}
		if l.closedForOutage || c.connections[line.ID] == 0 {
			continue
		}
		existing := false
		for _, intent := range intents {
			if intent.Purpose == "down" && intent.Request.Line == line.ID && intent.Request.Instance == s.Instance {
				existing = true
				break
			}
		}
		if existing {
			continue
		}
		var ids []string
		for _, v := range c.routedConns {
			if id := apps.ConnectionLine(&v.Connection); id != nil && *id == line.ID {
				ids = append(ids, v.ID)
			}
		}
		id := c.op.ID()
		intents = append(intents, closureIntent{ID: id, Purpose: "down", Request: engine.CloseRequest{OperationID: id, Line: line.ID, Instance: s.Instance, ConnectionIDs: ids}})
		l.closedForOutage = true
	}
	c.mu.Unlock()
	if len(intents) == 0 {
		return c.applyPolicy(ctx, true)
	}
	return c.applyWithClosures(ctx, p, intents, gen)
}

var defaultTargets = []string{"1.1.1.1:443", "8.8.8.8:443", "9.9.9.9:443"}

const (
	// waitingAfterMS: a line's apps have waited this long for a server, with
	// no answer since, so they are stuck on it.
	waitingAfterMS = 1500
	// confirmStaggerMS spaces the side-by-side full checks that confirm a
	// failure while apps wait, so the line must stay silent across all of them,
	// not for one instant.
	confirmStaggerMS = 2000
	// pingKeepMS: how long a busy line shows the same ping before a new one.
	pingKeepMS = 60000
	// lineBusyBps: routed download traffic at or above this rate means the line
	// is busy carrying real work, not silently dead.
	lineBusyBps = 16 * 1024
	// lineUploadBusyBps: upload at or above this rate on a slow asymmetric
	// uplink (such as 1 Mbps ADSL) can fill the router's upload queue and
	// choke downloads and internet tests.
	lineUploadBusyBps = 8 * 1024
	// uploadDrainMS: after an upload burst stops, the router's upload buffer
	// can take several seconds to drain before pings and tests answer again.
	uploadDrainMS = 5000
	// An upload is one that keeps going when it grew in uploadingPolls polls
	// with no pause longer than uploadPauseMS (see uploadingLocked).
	uploadingPolls = 3
	uploadPauseMS  = 3000
	// lastLookMS bounds the one more full check a working line gets when the
	// check that would call it down began longer ago than this. A check that
	// waits out its 10 s timeout tells how the line was back then. It may work
	// again by now, and calling it down closes every connection it carries.
	lastLookMS = 3000
	// receivingPolls: a line that brought apps data from the internet in this
	// many polls while a check ran is working, however little data it was. A
	// keep-alive's answer now and then is less than that.
	receivingPolls = 3
	// recentMS is how far back the log looks when a line goes down.
	recentMS = 15000
)

// upload follows what one connection has sent.
type upload struct {
	sent   float64
	polls  int   // polls it grew in, one after another
	grewAt int64 // the last of them
}

// uploadingLocked returns the bytes a second that uploads bring over each line
// for certain. The system takes an app's data into the connection's buffer at
// once, also on a dead line, so a TCP upload counts from uploadingPolls polls
// on: only the other side taking the data makes room for more. A UDP upload
// counts while its server answers.
func (c *Core) uploadingLocked(connections []engine.Connection, now int64) map[string]float64 {
	next := make(map[string]upload, len(connections))
	bytes := map[string]float64{}
	for i := range connections {
		v := &connections[i]
		u := upload{sent: v.Upload}
		if prev, ok := c.uploads[v.ID]; ok {
			u.polls, u.grewAt = prev.polls, prev.grewAt
			if v.Upload > prev.sent {
				if now-prev.grewAt > uploadPauseMS {
					u.polls = 0
				}
				u.polls, u.grewAt = u.polls+1, now
				sure := u.polls >= uploadingPolls
				if !v.TCP {
					was, seen := c.prevConnDown[v.ID]
					sure = seen && v.Download > was
				}
				if line := apps.ConnectionLine(&v.Connection); line != nil && sure {
					bytes[*line] += v.Upload - prev.sent
				}
			}
		}
		next[v.ID] = u
	}
	seconds := max(float64(now-c.uploadsAt)/1000, 0.2)
	c.uploads, c.uploadsAt = next, now
	for id := range bytes {
		bytes[id] /= seconds
	}
	return bytes
}

// lanePoll is what a line carried in one poll.
type lanePoll struct {
	at       int64
	down, up float64 // bytes a second
	received bool    // an app got data from the internet
}

// fromInternet reports whether data on a connection came from beyond the
// line's own network. A provider's DNS server and a modem's own page can
// answer while the internet behind them is gone.
func fromInternet(v *engine.Connection) bool {
	to := v.Destination.Addr().Unmap()
	return to.IsGlobalUnicast() && !to.IsPrivate() && v.Destination.Port() != 53
}

// carriedSinceLocked reports whether the line carried enough since a check
// began to show that it works, though the check got no answer.
func (c *Core) carriedSinceLocked(id string, l *lane, began int64) bool {
	if c.tracker.LineRate(id).Down >= lineBusyBps ||
		(l.busyAt != nil && *l.busyAt >= began) ||
		(l.uploadBusyAt != nil && *l.uploadBusyAt >= began-uploadDrainMS) {
		return true
	}
	if l.health.Offline || l.health.AwaitingPass {
		return false
	}
	received := 0
	for _, p := range l.recent {
		if p.received && p.at > began {
			received++
		}
	}
	return received >= receivingPolls || c.evidenceCountSinceLocked(id, began+1) >= 2
}

// wantsLastLook reports whether a failed check that began at began would call
// a working line down on an answer that is no longer fresh.
func (c *Core) wantsLastLook(id string, l *lane, generation, round uint64, began int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lanes[id] == l && l.generation == generation && round >= l.passedRound &&
		!l.health.Offline && !l.health.AwaitingPass && l.health.ProbeFails == linehealth.ProbeFailsToFail-1 &&
		c.now()-began > lastLookMS && !c.carriedSinceLocked(id, l, began)
}

// logOutageLocked writes what is known about a line in use at the moment its
// checks call it down, so a report shows whether it was silent or only slow.
func (c *Core) logOutageLocked(id string, l *lane, failures []string) {
	now := c.now()
	down, up := 0.0, 0.0
	for _, p := range l.recent {
		if now-p.at < recentMS {
			down += p.down
			up += p.up
		}
	}
	waited := "no app was waiting for a server"
	if l.waitingSince != nil {
		waited = fmt.Sprintf("an app had waited %d s for a server", (now-*l.waitingSince)/1000)
	}
	c.log("%s fails its tests: in the last %d s it received about %.0f KB from %d servers and sent about %.0f KB, and %s. The last tests: %s",
		c.labelLocked(id), recentMS/1000, down/1024, c.evidenceCountSinceLocked(id, now-recentMS), up/1024, waited, strings.Join(failures, "; "))
}

func (l *lane) downSince() (int64, bool) {
	var since int64
	ok := false
	if l.offlineAt != nil {
		since, ok = *l.offlineAt, true
	}
	if l.health.RecoveredAt != nil && (!ok || *l.health.RecoveredAt > since) {
		since, ok = *l.health.RecoveredAt, true
	}
	return since, ok
}

func (c *Core) evidenceCountSinceLocked(id string, since int64) int {
	n := 0
	for _, at := range c.evidence[id] {
		if at >= since {
			n++
		}
	}
	return n
}

// waitingLinesLocked updates each line's waitingSince from one flow snapshot
// and reports the lines whose apps have waited waitingAfterMS for a server. A
// flow still connecting (no established upstream, no bytes) waits. A TCP flow
// with an established upstream, or any flow with bytes from its server,
// answered. A wait counts only if it began after the line's newest answer and
// after its last passed check, since either proves the line worked since. The
// wait spans short-lived flows: apps that give up and retry keep waiting.
func (c *Core) waitingLinesLocked(conns []engine.Connection, now int64) map[string]bool {
	if conns == nil {
		return nil // no observation: keep the last state, start nothing
	}
	type flow struct {
		line  string
		start int64
		conn  *engine.Connection
	}
	observed := make([]flow, 0, len(conns))
	answered := map[string]int64{}
	for i := range conns {
		line := apps.ConnectionLine(&conns[i].Connection)
		start, err := time.Parse(time.RFC3339Nano, conns[i].Start)
		if line == nil || err != nil {
			continue
		}
		f := flow{*line, start.UnixMilli(), &conns[i]}
		observed = append(observed, f)
		if f.conn.Host != "" && (f.conn.TCP || f.conn.Download > 0) {
			answered[f.line] = max(answered[f.line], f.start)
		}
	}
	oldest := map[string]int64{}
	for _, f := range observed {
		l := c.lanes[f.line]
		if l == nil || f.conn.Host != "" || f.conn.Download > 0 || f.conn.Upload > 0 || f.start <= max(answered[f.line], l.passedAt) {
			continue
		}
		if at, ok := oldest[f.line]; !ok || f.start < at {
			oldest[f.line] = f.start
		}
	}
	waiting := map[string]bool{}
	for id, l := range c.lanes {
		since, ok := oldest[id]
		if !ok {
			l.waitingSince = nil
			continue
		}
		if l.waitingSince == nil || *l.waitingSince <= max(answered[id], l.passedAt) || *l.waitingSince > since {
			l.waitingSince = ptr(since)
		}
		waiting[id] = now-*l.waitingSince >= waitingAfterMS
	}
	return waiting
}

// acceptProbe applies the two checks every probe result must pass before it
// may change a line's state. A quick result can never stand in for the full
// HTTPS check that brings a line back (spec §4.5), and a result from an engine
// instance that is no longer current says nothing about the current one. A
// rejected result becomes engineUnavailable, which changes nothing.
func acceptProbe(r engine.ProbeResult, quick bool, asked, current string) engine.ProbeResult {
	want := "full"
	if quick {
		want = "quick"
	}
	if r.Outcome == engine.Unavailable {
		return r
	}
	if r.Kind != want || r.Instance != asked || asked != current {
		return engine.ProbeResult{Outcome: engine.Unavailable, Kind: r.Kind, Instance: r.Instance}
	}
	return r
}

func customTargets(v any, explicit bool) bool {
	list := array(v)
	return explicit || (len(list) > 0 && !(len(list) == 2 && list[0] == defaultTargets[0] && list[1] == defaultTargets[1]))
}

func probeTargets(v any, custom bool) []string {
	out := []string{}
	for _, x := range array(v) {
		out = append(out, js.Text(x))
	}
	if custom && len(out) > 0 {
		return out
	}
	// The inherited default pair denotes the product defaults. A custom list
	// replaces all operators, rather than being silently appended to them.
	if len(out) == 0 || (len(out) == 2 && out[0] == defaultTargets[0] && out[1] == defaultTargets[1]) {
		return append([]string{}, defaultTargets...)
	}
	return out
}
func (c *Core) scheduleProbes(ctx context.Context, conns []engine.Connection) {
	c.mu.Lock()
	s := c.op.Engine.Snapshot()
	if s.Status != "on" || s.StartedWith == nil || (len(s.StartedWith.Lines) < 2 && !hasVirtualLines(s.StartedWith.Lines)) {
		c.mu.Unlock()
		return
	}
	now := c.now()
	for id, hosts := range c.evidence {
		for host, at := range hosts {
			if now-at > 30000 {
				delete(hosts, host)
			}
		}
		if len(hosts) == 0 {
			delete(c.evidence, id)
		}
	}
	waiting := c.waitingLinesLocked(conns, now)
	if conns != nil {
		nextConnDown := make(map[string]float64, len(conns))
		received := map[string]bool{}
		for _, conn := range conns {
			nextConnDown[conn.ID] = conn.Download
			line := apps.ConnectionLine(&conn.Connection)
			if line == nil || conn.Download <= 0 || conn.Host == "" {
				continue
			}
			l := c.lanes[*line]
			var seenAt int64
			if prev, ok := c.prevConnDown[conn.ID]; ok && conn.Download > prev {
				if fromInternet(&conn) {
					received[*line] = true
				}
				if l == nil || l.health.RecoveredAt == nil || (c.prevConnDownAt >= *l.health.RecoveredAt && now >= *l.health.RecoveredAt) {
					seenAt = now
				}
			}
			if seenAt == 0 {
				if start, err := time.Parse(time.RFC3339Nano, conn.Start); err == nil && now-start.UnixMilli() >= 0 && now-start.UnixMilli() <= 30000 {
					if l == nil || l.health.RecoveredAt == nil || start.UnixMilli() >= *l.health.RecoveredAt {
						seenAt = start.UnixMilli()
					}
				}
			}
			if seenAt == 0 {
				continue
			}
			if c.evidence[*line] == nil {
				c.evidence[*line] = map[string]int64{}
			}
			host := strings.ToLower(strings.TrimSuffix(conn.Host, "."))
			if seenAt > c.evidence[*line][host] {
				c.evidence[*line][host] = seenAt
			}
		}
		c.prevConnDown, c.prevConnDownAt = nextConnDown, now
		for id, l := range c.lanes {
			r := c.tracker.LineRate(id)
			l.recent[l.recentNext] = lanePoll{now, r.Down, r.Up, received[id]}
			l.recentNext = (l.recentNext + 1) % len(l.recent)
		}
	}
	type probeJob struct {
		line string
		run  func()
	}
	jobs := []probeJob{}
	for _, item := range c.itemsLocked() {
		l := c.lanes[item.ID]
		if !c.canTestLocked(item.ID, s) || l.health.HadAddress == nil || !*l.health.HadAddress {
			continue
		}
		doubt := l.health.InDoubt()
		// A line counts as down after ProbeFailsToFail failed full checks. While
		// its apps wait for servers, those checks run side by side, started
		// confirmStaggerMS apart, rather than one after another up to 15 s apart:
		// on a silent line each waits out its 10 s timeout, so in sequence the
		// apps waited about 40 s. A line nobody waits on, or one actively
		// downloading, uploading, or draining a recent upload, keeps that schedule.
		carryingNow := c.tracker.LineRate(item.ID).Down >= lineBusyBps ||
			(l.uploadBusyAt != nil && now-*l.uploadBusyAt <= uploadDrainMS)
		confirm := waiting[item.ID] && !l.health.Offline && !l.health.AwaitingPass && !carryingNow
		running := l.confirming
		if l.probing {
			running++
		}
		// While a down or returning line is waiting on a timed-out probe or the
		// retry pause, fresh multi-host traffic started after that probe is a
		// sign that the line is alive now: start one fresh full HTTPS check
		// right away instead of waiting out the stale timeout.
		freshRecovery := false
		if (l.health.Offline || l.health.AwaitingPass) && l.probeAt != nil && now-*l.probeAt >= confirmStaggerMS {
			if since, ok := l.downSince(); ok && c.evidenceCountSinceLocked(item.ID, max(since, *l.probeAt)+1) >= 2 {
				freshRecovery = true
			}
		}
		if confirm {
			if running >= linehealth.ProbeFailsToFail-l.health.ProbeFails || (l.probeAt != nil && now-*l.probeAt < confirmStaggerMS) {
				continue
			}
		} else if freshRecovery {
			if running >= 2 {
				continue
			}
		} else {
			if running > 0 {
				continue
			}
			wait := int64(15000)
			if doubt {
				wait = 5000
			}
			if l.probeAt != nil && now-*l.probeAt < wait {
				continue
			}
		}
		l.probeAt = ptr(now)
		confirmRound := confirm
		parallelRound := confirm || running > 0
		if parallelRound {
			l.confirming++
			doubt = true // a confirming or parallel recovery round is always a full check
		} else {
			l.probing = true
		}
		l.round++
		round := l.round
		generation := l.generation
		id := item.ID
		index := uint32(0)
		for _, a := range c.adapters {
			if a["alias"] == item.Alias {
				index = uint32(js.Number(a["index"]))
			}
		}
		// Apps' traffic stands in for a check, except while apps wait: traffic
		// from before the wait says nothing about the line now.
		realPassed := !confirmRound && len(c.evidence[id]) >= 2 && l.health.Up != nil && *l.health.Up && !l.health.Offline && !l.health.AwaitingPass
		// Traffic shows that the line works, not how fast it answers. On a line
		// that is always busy one slow reading would stay for good, so a quick
		// check takes a new one once it is old. A full check times a whole web
		// answer, several times a ping, so its reading counts as old at once.
		ping := realPassed && (l.delay == nil || now-l.pingedAt >= pingKeepMS)
		targets := probeTargets(c.values["probeTargets"], c.values["probeTargetsCustom"] == true)
		custom := customTargets(c.values["probeTargets"], c.values["probeTargetsCustom"] == true)
		operator := l.operator % len(targets)
		l.operator = (operator + 1) % len(targets)
		instance := s.Instance
		jobs = append(jobs, probeJob{id, func() {
			result := engine.ProbeResult{Outcome: engine.Unavailable}
			probe := func(ctx context.Context, target string, quick bool) engine.ProbeResult {
				answer := c.op.Engine.Probe(ctx, engine.ProbeRequest{OperationID: c.op.ID(), Line: id, Index: index, Target: target, Quick: quick, Custom: custom})
				return acceptProbe(answer, quick, instance, c.op.Engine.Snapshot().Instance)
			}
			// A full check asks two operators side by side. One good answer passes.
			failures := []string{}
			checkFully := func(ctx context.Context, first int) engine.ProbeResult {
				answers := make([]engine.ProbeResult, min(2, len(targets)))
				var checks sync.WaitGroup
				for i := range answers {
					checks.Add(1)
					go func() {
						defer checks.Done()
						defer c.op.Crash.Recover("line probe")
						answers[i] = probe(ctx, targets[(first+i)%len(targets)], false)
					}()
				}
				checks.Wait()
				out := engine.ProbeResult{Outcome: engine.LineFailed}
				unavailable := false
				for _, answer := range answers {
					if answer.Outcome == engine.Unavailable {
						unavailable = true
					}
					if answer.Outcome == engine.OK && out.Outcome != engine.OK {
						out = answer
					}
					if answer.Error != "" {
						failures = append(failures, answer.Error)
					}
				}
				if out.Outcome != engine.OK && unavailable {
					out.Outcome = engine.Unavailable
				}
				return out
			}
			pinged, lookedAgain := false, false
			if realPassed {
				result.Outcome = engine.OK
				if ping {
					if answer := probe(ctx, targets[operator], true); answer.Outcome == engine.OK {
						result.Delay, pinged = answer.Delay, true
					}
				}
			} else {
				if !doubt {
					result = probe(ctx, targets[operator], true)
					pinged = result.Outcome == engine.OK
				}
				if !pinged {
					first := operator
					if !doubt {
						first++
					}
					result = checkFully(ctx, first)
				}
				if result.Outcome == engine.LineFailed && c.wantsLastLook(id, l, generation, round, now) {
					look, cancel := context.WithTimeout(ctx, lastLookMS*time.Millisecond)
					result = checkFully(look, operator+2)
					if result.Outcome == engine.Unavailable && errors.Is(look.Err(), context.DeadlineExceeded) {
						result.Outcome = engine.LineFailed
						failures = append(failures, fmt.Sprintf("then no answer in %d s", lastLookMS/1000))
					}
					cancel()
					lookedAgain = true
				}
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			current := c.lanes[id]
			if current != l || l.generation != generation {
				return
			}
			if parallelRound {
				l.confirming--
			} else {
				l.probing = false
			}
			if result.Outcome == engine.Unavailable {
				return
			}
			if result.Outcome == engine.LineFailed && round < l.passedRound {
				return // a round started after this one has already passed
			}
			if result.Delay != nil {
				l.delay = ptr(math.Round(*result.Delay))
				l.pingedAt = 0
				if pinged {
					l.pingedAt = c.now()
				}
			} else if !realPassed {
				l.delay = nil
			}
			if result.Outcome == engine.LineFailed {
				if c.carriedSinceLocked(id, l, now) && !l.health.AwaitingPass {
					if l.health.Offline {
						c.laneLogLocked(l, "probe-busy", fmt.Sprintf("%s didn't answer a recovery test in time while carrying traffic", c.labelLocked(id)))
					} else {
						c.laneLogLocked(l, "probe-busy", fmt.Sprintf("%s didn't answer an internet test in time, but it is carrying traffic, so it still counts as working", c.labelLocked(id)))
					}
					return
				}
				if !l.health.Offline {
					c.laneLogLocked(l, "probe", fmt.Sprintf("%s didn't reach the internet in a test", c.labelLocked(id)))
				}
				// Parallel operator checks confirm one round, not three votes.
				wasOffline := l.health.Offline
				l.health.NoteProbe(ptr(false), now)
				if !wasOffline && l.health.Offline {
					l.offlineAt = ptr(c.now())
					if c.connections[id] > 0 {
						c.logOutageLocked(id, l, failures)
					}
				}
			} else {
				if lookedAgain {
					c.laneLogLocked(l, "last-look", fmt.Sprintf("%s was slow to answer but answers now, so it still counts as working", c.labelLocked(id)))
				}
				l.passedRound = max(l.passedRound, round)
				if !realPassed {
					l.passedAt = c.now()
				}
				l.health.NoteProbe(ptr(true), now)
				// A full certificate-verified HTTPS check plus real multi-host
				// downloads started since the outage already give two
				// independent proofs, so recovery doesn't wait five more seconds.
				if !realPassed && !pinged && l.health.Offline && l.health.ProbePasses >= 1 {
					if since, ok := l.downSince(); ok && c.evidenceCountSinceLocked(id, since) >= 2 {
						l.health.NoteProbe(ptr(true), now)
					}
				}
				if !l.health.Offline {
					l.offlineAt = nil
				}
			}
		}})
	}
	c.mu.Unlock()
	for _, job := range jobs {
		run := func() { defer c.op.Crash.Recover("line probe"); job.run() }
		if c.op.ProbeBackground != nil {
			c.op.ProbeBackground(job.line, run)
		} else {
			c.op.Background(run)
		}
	}
}

func (c *Core) canTestLocked(id string, s engine.Snapshot) bool {
	if s.Status != "on" || s.StartedWith == nil || (len(s.StartedWith.Lines) < 2 && !hasVirtualLines(s.StartedWith.Lines)) || c.exhausted[id] {
		return false
	}
	for _, line := range s.StartedWith.Lines {
		if line.ID == id {
			return true
		}
	}
	return false
}

func (c *Core) laneLogLocked(l *lane, key, text string) {
	if l.logged == nil {
		l.logged = map[string]int64{}
	}
	if at, ok := l.logged[key]; ok && c.now()-at < 30000 {
		return
	}
	l.logged[key] = c.now()
	c.log("%s", text)
}

// Run schedules polls after their previous completion, so a slow read never
// creates an unbounded queue. Workers have independent deadlines and generations.
func (c *Core) Run() {
	every := func(period time.Duration, run func(context.Context) error) {
		c.op.Background(func() {
			for {
				if err := run(c.ctx); err != nil {
					c.log("background operation failed: %v", err)
				}
				select {
				case <-c.ctx.Done():
					return
				case <-c.op.Clock.After(period):
				}
			}
		})
	}
	every(time.Second, c.Poll)
	every(time.Second, c.Supervise)
	c.op.Background(func() {
		c.op.Platform.Stream(c.ctx, "network", func(b []byte) {
			v, err := js.Decode(b)
			if err != nil {
				c.log("network worker returned invalid JSON: %v", err)
				return
			}
			c.mu.Lock()
			gen := c.generation
			c.mu.Unlock()
			if err := c.ApplyNetwork(c.ctx, js.Object(v), gen, c.networkIssued.Add(1)); err != nil {
				c.log("adapter scan failed: %v", err)
			}
		}, func(err error) { c.log("network worker: %v; keeping last good adapter list", err) })
	})
	every(time.Minute, func(context.Context) error { return c.SaveUsage() })
	every(5*time.Second, c.retryUsage)
	for _, mode := range []string{"meters", "outside"} {
		if mode == "outside" && c.op.Mode == "proxy" {
			continue
		}
		mode := mode
		c.op.Background(func() {
			c.op.Platform.Stream(c.ctx, mode, func(b []byte) { c.HelperLine(b) }, func(err error) { c.log("%s worker: %v", mode, err) })
		})
	}
	c.op.Background(func() {
		select {
		case <-c.ctx.Done():
			return
		case <-c.op.Clock.After(time.Minute):
		}
		retry := []time.Duration{5 * time.Minute, 15 * time.Minute, 30 * time.Minute, time.Hour, 12 * time.Hour}
		failures := 0
		for {
			result, err := c.CheckUpdate(c.ctx, false)
			if err != nil {
				c.log("update check: %v", err)
			}
			wait := 12 * time.Hour
			if result == "failed" {
				wait = retry[min(failures, len(retry)-1)]
				failures++
			} else {
				failures = 0
			}
			select {
			case <-c.ctx.Done():
				return
			case <-c.op.Clock.After(wait):
			}
		}
	})
}
func (c *Core) CheckUpdate(ctx context.Context, force bool) (string, error) {
	c.mu.Lock()
	call := c.updateCheck
	if call == nil {
		enabled := c.op.Mode != "proxy" && (force || c.values["checkForUpdates"] == true)
		if !enabled {
			c.mu.Unlock()
			return "off", nil
		}
		call = &updateCall{done: make(chan struct{})}
		c.updateCheck = call
		c.mu.Unlock()
		// The shared check belongs to Control, not to the first HTTP client's
		// connection. Its checker supplies the same 15-second deadline as Node.
		call.result = c.checkUpdateNow(c.ctx)
		c.mu.Lock()
		c.updateCheck = nil
		close(call.done)
		c.mu.Unlock()
	} else {
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return "failed", ctx.Err()
		case <-call.done:
		}
	}
	c.mu.Lock()
	skipped := call.result == "available" && c.offer != nil && c.values["skippedUpdate"] == c.offer.Version
	c.mu.Unlock()
	if force && skipped {
		if err := c.save(map[string]any{"skippedUpdate": nil}); err != nil {
			return "failed", err
		}
	}
	return call.result, nil
}

type updateCall struct {
	done   chan struct{}
	result string
}

// updateChecked is when GitHub was last asked for a newer version, and what
// came of it, so the window doesn't call a PC up to date without knowing.
type updateChecked struct {
	At     int64  `json:"at"`
	Result string `json:"result"`
}

func (c *Core) checkUpdateNow(ctx context.Context) string {
	var offer *updates.Offer
	var err error
	if c.op.CheckUpdate == nil {
		err = fmt.Errorf("update checker not configured")
	} else {
		offer, err = c.op.CheckUpdate(ctx)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		reason := err.Error()
		if errors.Is(err, context.DeadlineExceeded) {
			reason = "no answer within 15 seconds"
		}
		if reason != c.lastUpdateFailure {
			c.log("could not check for updates: %s", reason)
		}
		c.lastUpdateFailure = reason
		c.lastCheck = &updateChecked{c.now(), "failed"}
		return "failed"
	}
	if offer != nil && (c.offer == nil || c.offer.Version != offer.Version) {
		c.log("Net Switch %s is available (this is %s)", offer.Version, c.op.Version)
	}
	c.offer = offer
	c.lastUpdateFailure = ""
	c.lastCheck = &updateChecked{c.now(), "latest"}
	if offer != nil {
		c.lastCheck.Result = "available"
	}
	return c.lastCheck.Result
}
