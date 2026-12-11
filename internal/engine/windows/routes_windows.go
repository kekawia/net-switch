//go:build windows

package winengine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/kekawia/net-switch/internal/engine/flows"
	"github.com/kekawia/net-switch/internal/engine/platform"
	"github.com/kekawia/net-switch/internal/journal"
	"github.com/kekawia/net-switch/internal/wintun"
	"golang.org/x/sys/windows"
)

type bindingTable map[string]Adapter

// lineCloser is the flow table's part in a line event.
type lineCloser interface {
	CloseFlows(flows.Selector, uint64) (flows.CloseResult, error)
	CloseLineSource(line string, source netip.Addr) flows.CloseResult
}

// closeLost closes what a binding change took away (SYSTEM-DESIGN 5.7): every
// flow of a line that went down or moved, and, on a line still up, the flows
// using an address no longer valid on it. Only that line's flows close, by
// line and source together; deprecation alone closes nothing.
func closeLost(table lineCloser, old, current bindingTable) {
	for _, line := range lostLines(old, current) {
		table.CloseFlows(flows.Selector{Line: line}, 0)
	}
	for line, addresses := range lostSources(old, current) {
		for _, addr := range addresses {
			table.CloseLineSource(line, addr)
		}
	}
}

func (r *Routes) StopPhase(name string) func() {
	return r.timings.begin("engine.stop." + name)
}

type Routes struct {
	retirementError func() error
	healthIndex     atomic.Uint32
	Instance        string
	mu              sync.Mutex
	session         *journal.Session
	objects         *objects
	tun             *wintun.Session
	lines           []platform.Line
	configured      map[string]bool
	bindings        atomic.Pointer[bindingTable]
	statsBindings   atomic.Pointer[bindingTable]
	statsTun        atomic.Pointer[wintun.Session]
	active          atomic.Bool
	capture         []journal.Fingerprint
	address6        journal.Fingerprint // the TUN's IPv6 address, live only while systemIPv6
	address6Live    bool
	systemIPv6      bool // another adapter has public IPv6 (publicIPv6)
	vpnRoutes       map[string]journal.Fingerprint
	permissions     []journal.Creation
	cancel          context.CancelFunc
	done            chan struct{}
	Table           *flows.Table
	Fatal           func(error)
	onVPNFirewall   func(platform.VPNFirewall)
	fwMu            sync.Mutex
	fwIndex         int
	fwPort          uint16
	fwKey           [32]byte
	fwStepped       bool
	timings         *phaseTimings
	trace           *packetTrace
}

func NewRoutes(store journal.Store, lock journal.Locker, instance string) (*Routes, error) {
	trace := newPacketTrace()
	timings := &phaseTimings{values: map[string]phaseTiming{}, trace: trace != nil}
	defer timings.begin("recovery.total")()
	o := &objects{recovering: true, timings: timings}
	measured := measuredJournalStore{Store: store, timings: timings, beforeRemoved: o.commitFirewallBatch}
	var journalStore journal.Store = measured
	if _, compact := store.(journal.Compactor); compact {
		journalStore = compactingJournalStore{measured}
	}
	j := &journal.Journal{Store: journalStore, Lock: lock, Kinds: make(map[string]journal.Object)}
	for _, kind := range []string{"adapter", "interface", "dns", "address", "route", "vpn-route", "wfp-sublayer", "wfp-filter"} {
		j.Kinds[kind] = object{o, kind}
	}
	// The precise boot identity is persisted for diagnosis; the complete live
	// object identity, not boot age, governs deletion.
	boot, err := bootIdentity()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := j.Open(ctx, boot, instance)
	if err != nil {
		return nil, err
	}
	if disk, ok := store.(*diskJournal); ok {
		o.adapterLUID, err = disk.adapterHistory(boot)
		if err != nil {
			s.Close()
			return nil, err
		}
		o.saveAdapterLUID = func(luid uint64) error { return disk.saveAdapterHistory(boot, luid) }
	}
	if _, ok := lock.(OwnershipLock); ok {
		ownershipDir, err := resolvedOwnershipDirectory()
		if err != nil {
			s.Close()
			return nil, err
		}
		mh, err := readMachineAdapterHistory(ownershipDir, boot)
		if err != nil {
			s.Close()
			return nil, err
		}
		o.retiredLegacy = mh.Legacy
		if o.adapterLUID == 0 && mh.Default != 0 {
			o.adapterLUID = mh.Default
		}
		prevSave := o.saveAdapterLUID
		o.saveAdapterLUID = func(luid uint64) error {
			if prevSave != nil {
				if err := prevSave(luid); err != nil {
					return err
				}
			}
			cur, err := readMachineAdapterHistory(ownershipDir, boot)
			if err != nil {
				return err
			}
			cur.Default = luid
			return writeMachineAdapterHistory(ownershipDir, cur)
		}
	}
	if err := s.Cleanup(ctx); err != nil {
		s.Close()
		return nil, fmt.Errorf("engine crash recovery: %w", errors.Join(err, o.closeFirewall()))
	}
	o.recovering = false
	r := &Routes{Instance: instance, session: s, objects: o, vpnRoutes: map[string]journal.Fingerprint{}, timings: timings, trace: trace}
	b := bindingTable{}
	r.bindings.Store(&b)
	return r, nil
}

func (r *Routes) Close() error {
	return errors.Join(r.Cleanup(context.Background()), r.session.Close(), r.objects.closeFirewall())
}

func (r *Routes) OpenTun(ctx context.Context) (platform.TunDevice, error) {
	defer r.timings.begin("tun.setup.total")()
	r.mu.Lock()
	defer r.mu.Unlock()
	tun, err := r.openTun(ctx)
	if err != nil {
		r.objects.recovering = true
		cleanup := r.session.Cleanup(context.WithoutCancel(ctx))
		cleanup = errors.Join(cleanup, r.objects.abortFirewallBatch())
		r.objects.recovering = false
		return nil, errors.Join(err, cleanup)
	}
	return tun, nil
}

func (r *Routes) openTun(ctx context.Context) (platform.TunDevice, error) {
	fp := journal.Fingerprint{"name": "NetSwitch", "guid": wintun.DefaultGUID, "driver": "Wintun"}
	if err := r.session.Create(ctx, "adapter", fp); err != nil {
		return nil, err
	}
	a := r.objects.adapter
	var index uint32
	luid := a.LUID()
	if err := api("ConvertInterfaceLuidToIndex", uintptr(unsafe.Pointer(&luid)), uintptr(unsafe.Pointer(&index))); err != nil {
		return nil, err
	}
	base := journal.Fingerprint{"guid": wintun.DefaultGUID, "luid": number(luid), "index": number(uint64(index))}
	r.healthIndex.Store(index)
	var setup []journal.Creation
	for _, family := range []uint16{windows.AF_INET, windows.AF_INET6} {
		fp := maps.Clone(base)
		fp["family"] = number(uint64(family))
		finish := r.timings.begin("interface.inspect")
		row, err := readInterface(fp)
		finish()
		if err != nil {
			return nil, err
		}
		before, err := json.Marshal(settings(row))
		if err != nil {
			return nil, err
		}
		fp["before"] = string(before)
		if settings(row) != desiredInterface() {
			setup = append(setup, journal.Creation{Kind: "interface", Fingerprint: maps.Clone(fp)})
		}
		finish = r.timings.begin("dns.inspect")
		registration, err := dnsRegistration(fp)
		finish()
		if err != nil {
			return nil, err
		}
		fp["before"] = number(uint64(registration))
		if registration != 0 {
			setup = append(setup, journal.Creation{Kind: "dns", Fingerprint: maps.Clone(fp)})
		}
	}
	address4 := maps.Clone(base)
	address4["prefix"] = "198.18.0.1/30"
	setup = append(setup, journal.Creation{Kind: "address", Fingerprint: address4})
	r.address6 = maps.Clone(base)
	r.address6["prefix"] = "fdfe:dcba:9876::1/126"
	r.address6Live = false
	layer := journal.Creation{Kind: "wfp-sublayer", Fingerprint: wfpLayerFingerprint(r.Instance)}
	filters := wfpFilterFingerprints(r.Instance, luid, index)
	setup = append(setup, layer)
	setup = append(setup, filters...)
	if err := func() (err error) {
		r.objects.wfpCreates = 1 + len(filters)
		defer func() { err = errors.Join(err, r.objects.abortFirewallBatch()) }()
		return r.session.CreateBatch(ctx, setup)
	}(); err != nil {
		return nil, err
	}
	r.permissions = append([]journal.Creation{layer}, filters...)
	finish := r.timings.begin("tun.session.open")
	s, err := a.StartSession()
	finish()
	if err != nil {
		return nil, err
	}
	r.tun = s
	r.statsTun.Store(s)
	r.capture = nil
	for _, prefix := range CapturePrefixes() {
		fp := maps.Clone(base)
		fp["prefix"], fp["metric"], fp["protocol"] = prefix.String(), "0", "3"
		fp["nextHop"] = "0.0.0.0"
		if prefix.Addr().Is6() {
			fp["nextHop"] = "::"
		}
		r.capture = append(r.capture, fp)
	}
	// Session.Close leaves adapter ownership with the journal. Cleanup first
	// removes capture, then addresses/settings, then the adapter itself.
	return &measuredTun{Session: s, timings: r.timings, trace: r.trace}, nil
}

func (r *Routes) Bindings() map[string]Adapter {
	if view := r.statsBindings.Load(); view != nil {
		return maps.Clone(*view)
	}
	return nil
}

// Called by the route writer; readers never wait for adapter/WFP checks.
func (r *Routes) publishBindings(b bindingTable) {
	out := make(map[string]Adapter, len(r.configured))
	for id, a := range b {
		if r.configured[id] {
			out[id] = a
		}
	}
	view := bindingTable(out)
	r.bindings.Store(&b)
	r.statsBindings.Store(&view)
}

func (r *Routes) TunStats() wintun.Stats {
	if tun := r.statsTun.Load(); tun != nil {
		return tun.Stats() // Session.Stats itself never waits for driver teardown
	}
	return wintun.Stats{}
}

func (r *Routes) resolve(lines []platform.Line) (bindingTable, error) {
	adapters, err := readAdapters()
	if err != nil {
		return nil, err
	}
	r.systemIPv6 = publicIPv6(adapters)
	return resolveBindings(lines, adapters, r.lines, r.bindings.Load()), nil
}

// publicIPv6 reports whether an adapter other than Net Switch's own can reach
// IPv6 on the internet: it is up, has an IPv6 default route and an address
// that is neither link-local nor unique-local (fc00::/7).
//
// The TUN offers IPv6 to apps only then (SYSTEM-DESIGN 5.4 item 7 and 5.5,
// as on Linux). While it holds an IPv6 address, Windows tells apps IPv6
// works. With no line able to carry it, the engine refuses every IPv6
// connection, but Windows retries a refused connect for about 2 s, so apps
// that try IPv6 first (curl, browsers) waited about 200 ms on each new
// connection before falling back to IPv4: about 270 ms per connect through
// Net Switch against 90 ms direct on the owner's PC (2026-12-11). Without the
// address, IPv6 fails at once and apps go straight to IPv4. While any other
// adapter has public IPv6, the address stays, so the capture routes keep
// apps' IPv6 inside Net Switch instead of leaving through that adapter.
func publicIPv6(adapters []Adapter) bool {
	for _, a := range adapters {
		if a.ID == wintun.DefaultGUID || !a.Up || !a.Default6 {
			continue
		}
		for _, addr := range a.Addresses {
			if addr.Is6() && addr.IsGlobalUnicast() && !addr.IsPrivate() {
				return true
			}
		}
	}
	return false
}

// syncIPv6AddressLocked gives the TUN its IPv6 address while systemIPv6 holds,
// and takes it away when it no longer does.
func (r *Routes) syncIPv6AddressLocked(ctx context.Context) error {
	if r.session == nil || r.address6 == nil || r.systemIPv6 == r.address6Live {
		return nil
	}
	if r.systemIPv6 {
		if err := r.session.Create(ctx, "address", r.address6); err != nil {
			return err
		}
	} else if err := r.session.Remove(ctx, "address", r.address6); err != nil {
		return err
	}
	r.address6Live = r.systemIPv6
	return nil
}

func resolveBindings(lines []platform.Line, adapters []Adapter, previousLines []platform.Line, previous *bindingTable) bindingTable {
	b := make(bindingTable, len(lines))
	for _, l := range lines {
		identity := l.Interface
		if identity == "" {
			identity = l.ID
		}
		// The platform monitor may see an alias rename before Control does.
		// An unchanged selector retains its discovered physical identity while
		// that adapter still exists. Do not mistake its old name for removal,
		// or let a different adapter reusing that name steal the live binding.
		if previous != nil {
			for _, prior := range previousLines {
				if prior.ID != l.ID || prior.Interface != l.Interface {
					continue
				}
				bound, ok := (*previous)[l.ID]
				if ok && bound.ID != "" {
					for _, a := range adapters {
						if a.ID == bound.ID {
							b[l.ID] = a
							break
						}
					}
				}
				break
			}
		}
		if _, retained := b[l.ID]; retained {
			continue
		}
		for _, a := range adapters {
			if identity == a.ID || identity == a.Alias {
				b[l.ID] = a
				break
			}
		}
	}
	return b
}
func (r *Routes) Prepare(ctx context.Context, lines []platform.Line) error {
	defer r.timings.begin("lines.prepare")()
	if err := ctx.Err(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var osLines []platform.Line
	wanted := make(map[string]bool, len(lines))
	for _, l := range lines {
		if l.Proxy != nil {
			continue
		}
		osLines = append(osLines, l)
		wanted[l.ID] = true
	}
	retained := retainLineSelectors(osLines, r.lines, r.Table)
	b, err := r.resolve(retained)
	if err != nil {
		return err
	}
	if err := r.syncVPNRoutes(ctx, retained, wanted, b); err != nil {
		return err
	}
	r.lines, r.configured = retained, wanted
	r.publishBindings(b)
	return nil
}
func (r *Routes) Capture(ctx context.Context) error {
	defer r.timings.begin("route.capture.total")()
	r.mu.Lock()
	defer r.mu.Unlock()
	capture := make([]journal.Creation, 0, len(r.capture))
	for _, fp := range r.capture {
		capture = append(capture, journal.Creation{Kind: "route", Fingerprint: fp})
	}
	if err := r.syncIPv6AddressLocked(ctx); err != nil {
		return err
	}
	if err := r.session.CreateBatch(ctx, capture); err != nil {
		return err
	}
	run, cancel := context.WithCancel(context.Background())
	r.cancel, r.done = cancel, make(chan struct{})
	r.active.Store(true)
	go r.monitor(run, r.done)
	return nil
}

func (r *Routes) syncVPNRoutes(ctx context.Context, lines []platform.Line, configured map[string]bool, b bindingTable) error {
	if r.tun == nil || r.session == nil {
		return nil
	}
	if r.vpnRoutes == nil {
		r.vpnRoutes = map[string]journal.Fingerprint{}
	}
	desired := map[string]journal.Fingerprint{}
	for _, l := range lines {
		if !configured[l.ID] || !l.VPN {
			continue
		}
		a, ok := b[l.ID]
		if !ok || !a.Up {
			continue
		}
		if !a.Default4 && a.Index4 != 0 && hasWinAddrFamily(a.Addresses, false) {
			fp := journal.Fingerprint{
				"guid": a.ID, "luid": number(a.LUID), "index": number(uint64(a.Index4)),
				"prefix": "0.0.0.0/0", "nextHop": "0.0.0.0", "metric": "4096", "protocol": "3",
			}
			desired[a.ID+"|4"] = fp
			a.Default4 = true
		}
		if !a.Default6 && a.Index6 != 0 && hasWinAddrFamily(a.Addresses, true) {
			fp := journal.Fingerprint{
				"guid": a.ID, "luid": number(a.LUID), "index": number(uint64(a.Index6)),
				"prefix": "::/0", "nextHop": "::", "metric": "4096", "protocol": "3",
			}
			desired[a.ID+"|6"] = fp
			a.Default6 = true
		}
		b[l.ID] = a
	}
	for key, fp := range desired {
		live, found, err := (object{r.objects, "vpn-route"}).Inspect(ctx, fp)
		if err != nil {
			return err
		}
		if !found || !maps.Equal(live, fp) {
			if err := r.session.Create(ctx, "vpn-route", fp); err != nil {
				return err
			}
		}
		r.vpnRoutes[key] = fp
	}
	for key, fp := range r.vpnRoutes {
		if _, ok := desired[key]; ok {
			continue
		}
		if err := r.session.Remove(ctx, "vpn-route", fp); err != nil {
			return err
		}
		delete(r.vpnRoutes, key)
	}
	return nil
}

func (r *Routes) monitor(ctx context.Context, done chan struct{}) {
	defer close(done)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		r.mu.Lock()
		if r.Table != nil {
			kept := r.lines[:0]
			for _, l := range r.lines {
				if r.configured[l.ID] || r.Table.ReferencesLine(l.ID) {
					kept = append(kept, l)
				}
			}
			r.lines = kept
		}
		b, err := r.resolve(r.lines)
		if err == nil {
			err = r.syncVPNRoutes(ctx, r.lines, r.configured, b)
		}
		old := r.bindings.Load()
		if err == nil {
			r.publishBindings(b)
			if r.Table != nil {
				closeLost(r.Table, *old, b)
			}
		}
		// A down Wintun adapter is not a removed adapter. Its session remains
		// registered until the ordered reader gets ErrAdapterRemoved. Restore
		// lost owned routes when it comes back; never create a new session
		// merely because GetIfEntry2 reports down.
		up := false
		if err == nil && r.objects.adapter != nil {
			row := windows.MibIfRow2{InterfaceLuid: r.objects.adapter.LUID()}
			err = windows.GetIfEntry2Ex(windows.MibIfEntryNormal, &row)
			if missing(err) {
				err = nil
			} else {
				up = err == nil && row.OperStatus == windows.IfOperStatusUp
			}
		}
		if err == nil && up {
			err = r.syncIPv6AddressLocked(ctx)
		}
		if err == nil && up {
			for _, permission := range r.permissions {
				live, found, inspectErr := (object{r.objects, permission.Kind}).Inspect(ctx, permission.Fingerprint)
				if inspectErr != nil {
					err = inspectErr
					break
				}
				if !found {
					if err = r.session.Create(ctx, permission.Kind, permission.Fingerprint); err != nil {
						break
					}
				} else if !maps.Equal(live, permission.Fingerprint) {
					err = fmt.Errorf("owned WFP ICMP permission changed (%s): expected=%v observed=%v", permission.Kind, permission.Fingerprint, live)
					break
				}
			}
		}
		if err == nil && up {
			var captured func(journal.Fingerprint) (journal.Fingerprint, bool)
			captured, err = r.captureRoutes()
			for _, fp := range r.capture {
				if err != nil {
					break
				}
				live, found := captured(fp)
				if !found {
					if err = r.session.Create(ctx, "route", fp); err != nil {
						break
					}
				} else if !maps.Equal(live, fp) {
					err = fmt.Errorf("owned capture route changed: found=%t expected=%v observed=%v", found, fp, live)
					break
				}
			}
		}
		fatal := r.Fatal
		onFW := r.onVPNFirewall
		r.mu.Unlock()
		if err != nil && ctx.Err() == nil && fatal != nil {
			fatal(err)
			return
		}
		if err == nil && up && ctx.Err() == nil && onFW != nil {
			if fw := r.checkLiveVPNFirewall(ctx); fw != nil {
				onFW(*fw)
				return
			}
		}
	}
}

// captureRoutes reads the route table once and answers for each capture route
// what object.Inspect answers for one: not found when the TUN's identity
// changed or the route is gone, else the fingerprint with the live metric,
// protocol and any foreign flags. The monitor checks about a hundred capture
// routes every second; one at a time that was three system calls each.
func (r *Routes) captureRoutes() (func(journal.Fingerprint) (journal.Fingerprint, bool), error) {
	defer r.timings.begin("route.capture.inspect")()
	type key struct {
		luid    uint64
		prefix  netip.Prefix
		nextHop netip.Addr
	}
	matches := map[string]bool{}
	for _, fp := range r.capture {
		id := fp["luid"] + "/" + fp["index"] + "/" + fp["guid"]
		if _, done := matches[id]; done {
			continue
		}
		match, err := interfaceMatches(fp)
		if err != nil {
			return nil, err
		}
		matches[id] = match
	}
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_UNSPEC, &table); err != nil {
		return nil, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	rows := map[key]windows.MibIpForwardRow2{}
	for _, row := range table.Rows() {
		prefix := netip.PrefixFrom(address(row.DestinationPrefix.Prefix), int(row.DestinationPrefix.PrefixLength))
		rows[key{row.InterfaceLuid, prefix, address(row.NextHop)}] = row
	}
	return func(fp journal.Fingerprint) (journal.Fingerprint, bool) {
		if !matches[fp["luid"]+"/"+fp["index"]+"/"+fp["guid"]] {
			return nil, false
		}
		row, ok := rows[key{uintField(fp, "luid"), netip.MustParsePrefix(fp["prefix"]), netip.MustParseAddr(fp["nextHop"])}]
		if !ok {
			return nil, false
		}
		live := maps.Clone(fp)
		live["metric"], live["protocol"] = number(uint64(row.Metric)), number(uint64(row.Protocol))
		if row.Publish != 0 || row.AutoconfigureAddress != 0 || row.Loopback != 0 {
			live["foreignFlags"] = fmt.Sprintf("publish=%d autoconfigure=%d loopback=%d", row.Publish, row.AutoconfigureAddress, row.Loopback)
		}
		return live, true
	}, nil
}

func (r *Routes) Quiesce() {
	r.active.Store(false)
	r.mu.Lock()
	cancel, done := r.cancel, r.done
	r.cancel, r.done = nil, nil
	r.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
}

func (r *Routes) Cleanup(ctx context.Context) (err error) {
	defer r.timings.begin("cleanup.total")()
	r.Quiesce()
	r.mu.Lock()
	defer r.mu.Unlock()
	if tun := r.tun; tun != nil {
		// No WFP transaction or adapter mutation may overlap registrar exit.
		// This also covers direct Routes.Close and recovery/rollback callers.
		finish := r.timings.begin("tun.session.join.wait")
		joinErr := tun.Close()
		if joinErr == nil && r.retirementError != nil {
			joinErr = r.retirementError()
		}
		finish()
		if joinErr != nil {
			return fmt.Errorf("native session retirement failed before journal cleanup: %w", joinErr)
		}
	}
	r.objects.recovering = true
	err = r.session.Cleanup(ctx)
	err = errors.Join(err, r.objects.abortFirewallBatch())
	r.objects.recovering = false
	if err == nil {
		r.capture = nil
		r.address6, r.address6Live = nil, false
		r.vpnRoutes = map[string]journal.Fingerprint{}
		r.permissions = nil
		r.tun = nil
		r.statsTun.Store(nil)
		r.fwMu.Lock()
		r.fwIndex, r.fwPort = 0, 0
		r.fwMu.Unlock()
	}
	return err
}

func (r *Routes) binding(line string, v6 bool) (Adapter, netip.Addr, error) {
	b := r.bindings.Load()
	if b == nil {
		return Adapter{}, netip.Addr{}, errors.New("line bindings not ready")
	}
	a, ok := (*b)[line]
	if !ok || !a.Up || (v6 && (!a.Default6 || a.Index6 == 0)) || (!v6 && (!a.Default4 || a.Index4 == 0)) {
		return Adapter{}, netip.Addr{}, fmt.Errorf("line %q has no usable default on its own interface", line)
	}
	for _, addr := range a.Addresses {
		if addr.Is6() == v6 {
			return a, addr, nil
		}
	}
	return Adapter{}, netip.Addr{}, fmt.Errorf("line %q has no source address for this family", line)
}
