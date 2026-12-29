package desktop

import (
	"fmt"
	"image"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	FlyoutMaxLines = 3
	// Up to four choices sit side by side on an app's track; with more, the
	// panel shows the chosen one and opens the window to change it.
	FlyoutMaxOptions = 4
	byteMB           = 1024.0 * 1024.0
	byteGB           = 1024.0 * byteMB
)

// What the panel says where the busiest apps go, the same words as the window.
const (
	flyoutOffText      = "Routing is off. Every app uses Windows’ normal connection."
	flyoutOffTextLinux = "Routing is off. Every app uses your normal connection."
	flyoutHeldText     = "Routing is paused. Every app uses your VPN."
	flyoutStartingText = "Starting routing…"
	flyoutStoppingText = "Turning off routing…"
	flyoutNoAppsText   = "No app is using the internet right now."
	flyoutHiddenText   = "All apps in the list are hidden."
)

// FlyoutLine describes one line row inside the tray flyout.
type FlyoutLine struct {
	ID    string
	Name  string
	Color int
	// The line's picture: "wired", "wifi", "phone", "other", "vpn" or "proxy".
	Icon          string
	Main          bool
	VPN           bool
	ProxyProtocol string
	Blocked       bool
	Health        string
	Tone          string
	Healthy       bool
	// Under the name: the data used against its cap ("7.9 of 10 GB"), or
	// used so far on a metered line.
	Usage string
	// Its download speed, or "—" while routing is off or the line carries
	// nothing; Upload is empty then.
	Speed  string
	Upload string
	// Under the row: where its apps went, or what a VPN or proxy line carries.
	Note    string
	StandIn string
	Tip     string
}

// FlyoutOption describes one routing option for an app in the flyout.
type FlyoutOption struct {
	Value  string
	HasVal bool
	Send   *string
	Name   string
	Color  int
	Shared bool
}

// FlyoutApp describes one running/active app row inside the tray flyout.
type FlyoutApp struct {
	Name     string
	Path     string
	Identity string
	// Key asks Net Switch for the app's icon; HasIcon says it has one.
	Key     string
	HasIcon bool
	// Icon is the app's own picture once the desktop has fetched it.
	Icon image.Image
	// The line it is on, or nil for Shared. A cut-off app is on none.
	Choice  *string
	Blocked bool
	// Its download and upload speeds, or nothing while speeds aren't measured.
	Speed  string
	Upload string
	// Under the name: the speed it is held to, such as "Limited to 1.1 MB/s
	// down". A cut-off app shows none.
	Limit      string
	Initial    string
	CanMove    bool
	Score      float64
	HasTraffic bool
}

// FlyoutView holds the complete pre-computed view rendered by the tray flyout.
type FlyoutView struct {
	Available bool
	// Without Net Switch: what the panel says instead, and whether it is a problem.
	Message string
	Alert   bool
	// "dark" or "light" as chosen in Settings, or "" to follow Windows.
	Theme         string
	RoutingStatus string
	RoutingWanted bool
	// One of the window's notices, under the header: a VPN's kill switch, why
	// routing stopped, or saved data use. NoticeTone is "warn", "down" or "info".
	Notice     string
	NoticeTone string
	// What the apps' place says: routing off, starting, stopping or no app.
	// ShowApps says whether the busiest apps follow it.
	Body     string
	ShowApps bool
	// The Combine switch shows with two physical lines; CombineTip says why
	// it can't be turned on.
	CombineShown bool
	CombineOn    bool
	CanCombine   bool
	CombineTip   string
	// The Linux tray menu's one-line summary.
	Health        string
	HealthTone    string
	Lines         []FlyoutLine
	MoreLines     int
	SharingColors []int
	Options       []FlyoutOption
	CompactChoice bool
	Apps          []FlyoutApp
}

// UnavailableFlyout builds the view shown while Control cannot be reached.
func UnavailableFlyout(message string) FlyoutView {
	return FlyoutView{
		Available: false,
		Message:   message,
		Alert:     true,
		Lines:     []FlyoutLine{},
		Apps:      []FlyoutApp{},
	}
}

// flyoutContext is what each line's row needs from the rest of the state.
type flyoutContext struct {
	routingOn bool
	// Whether the app speeds are current. If not, none shows rather than a false zero.
	measuring bool
	names     map[string]string
	mainID    string
	sharing   bool
	apps      []map[string]any
}

// FlyoutFromState builds the flyout model from a /api/state response.
func FlyoutFromState(state map[string]any) FlyoutView {
	if state == nil {
		return UnavailableFlyout("Net Switch isn’t responding.")
	}
	routing := childMap(state, "routing")
	status := textVal(routing, "status")
	if status == "" {
		status = "off"
	}
	routingOn := status == "on"
	lines := stateLines(state)

	view := FlyoutView{
		Available:     true,
		RoutingStatus: status,
		RoutingWanted: optionalFlag(routing, "wanted", routingOn),
	}
	if theme := textVal(childMap(state, "settings"), "theme"); theme == "dark" || theme == "light" {
		view.Theme = theme
	}

	ctx := flyoutContext{
		routingOn: routingOn,
		measuring: routingOn && optionalFlag(routing, "measuring", true),
		names:     make(map[string]string, len(lines)),
		apps:      itemMaps(state, "apps"),
	}
	for i, line := range lines {
		if id, ok := hasStringVal(line, "id"); ok {
			if _, exists := ctx.names[id]; !exists {
				ctx.names[id] = LineLabel(line, i)
			}
		}
	}
	for _, line := range lines {
		if flagVal(line, "main") {
			if id, ok := hasStringVal(line, "id"); ok {
				ctx.mainID = id
				break
			}
		}
	}
	if ctx.mainID == "" && len(lines) > 0 {
		ctx.mainID, _ = hasStringVal(lines[0], "id")
	}

	combine := childMap(state, "combine")
	combineFeature := optionalFlag(childMap(state, "features"), "combine", true)
	combining := flagVal(combine, "on") && len(lines) > 1 && combineFeature
	ctx.sharing = combining && flagVal(combine, "active")
	physical, keptOut := 0, false
	for i, line := range lines {
		if isVirtualLine(line) {
			continue
		}
		physical++
		if flagVal(line, "strict") || flagVal(line, "exhausted") {
			keptOut = true
			continue
		}
		view.SharingColors = append(view.SharingColors, i%PaletteSize)
	}
	view.CombineShown = physical >= 2 && combineFeature
	view.CombineOn = combining
	view.CanCombine = combining || len(view.SharingColors) >= 2
	if !view.CanCombine {
		view.CombineTip = "Combining needs two physical connections. VPN and proxy lines stay separate."
		if keptOut {
			view.CombineTip = "Combining needs two lines that can be shared."
		}
	}

	hasVirtual := false
	all := make([]FlyoutLine, 0, len(lines))
	for i, line := range lines {
		if isVirtualLine(line) {
			hasVirtual = true
		}
		all = append(all, buildFlyoutLine(line, i, len(lines), ctx))
	}
	limit := FlyoutMaxLines
	if hasVirtual && limit < 4 {
		limit = 4
	}
	if len(all) < limit {
		limit = len(all)
	}
	view.Lines = append([]FlyoutLine{}, all[:limit]...)
	view.MoreLines = len(all) - len(view.Lines)

	linux := textVal(state, "system") == "linux"
	computeFlyoutHealth(&view, status, all, linux)
	vpn := heldBy(routing)
	if vpn != "" {
		view.HealthTone = "warning"
		view.Health = vpn + "’s kill switch paused routing"
	}
	// A quiet note in the Linux menu while routing and the lines are fine.
	if usageErr := textVal(state, "usageError"); usageErr != "" && view.HealthTone == "ok" {
		view.HealthTone = "info"
		if strings.HasPrefix(usageErr, "Corrupt usage history") {
			view.Health = "Saved data use was reset"
		} else {
			view.Health = "Can’t save data use right now"
		}
	}

	if combining {
		view.Options = append(view.Options, FlyoutOption{
			Name:   "Shared",
			Color:  -1,
			Shared: true,
		})
	}
	for i, line := range lines {
		id, ok := hasStringVal(line, "id")
		if !ok {
			continue
		}
		name := LineLabel(line, i)
		var send *string
		if combining || id != ctx.mainID {
			send = strPtr(id)
		}
		view.Options = append(view.Options, FlyoutOption{
			Value:  id,
			HasVal: true,
			Send:   send,
			Name:   name,
			Color:  i % PaletteSize,
		})
	}
	view.CompactChoice = len(view.Options) <= FlyoutMaxOptions
	view.Apps = flyoutApps(ctx, combining)

	// The apps' place says what the window's list says.
	stoppedForGood := status == "error" && !view.RoutingWanted
	switch {
	case vpn != "":
		view.Body = flyoutHeldText
	case status == "off" || stoppedForGood:
		view.Body = flyoutOffText
		if linux {
			view.Body = flyoutOffTextLinux
		}
	case status == "starting":
		view.Body = flyoutStartingText
		view.ShowApps = true
	case status == "stopping":
		view.Body = flyoutStoppingText
		view.ShowApps = true
	case status == "on" && len(ctx.apps) == 0:
		view.Body = flyoutNoAppsText
	case status == "on" && len(view.Apps) == 0:
		view.Body = flyoutHiddenText
	default:
		view.ShowApps = true
	}
	view.Notice, view.NoticeTone = flyoutNotice(state, status, view.RoutingWanted)
	return view
}

// heldBy names the VPN whose kill switch keeps Net Switch from routing, or ""
// while none does.
func heldBy(routing map[string]any) string {
	firewall := childMap(routing, "vpnFirewall")
	if !flagVal(firewall, "steppedOut") {
		return ""
	}
	// "VPN firewall" is the engine's word when it can't tell which VPN it is.
	if blocker := textVal(firewall, "blocker"); blocker != "" && blocker != "VPN firewall" {
		return blocker
	}
	return "Your VPN"
}

// flyoutNotice is the one notice of the window's that the panel repeats
// under its header, in the window's words: a VPN's kill switch, why routing
// stopped, or saved data use.
func flyoutNotice(state map[string]any, status string, wanted bool) (string, string) {
	routing := childMap(state, "routing")
	if vpn := heldBy(routing); vpn != "" {
		return vpn + "’s kill switch blocks Net Switch, so your PC uses the VPN alone. Net Switch starts again by itself when the VPN is off.", "warn"
	}
	if status == "error" {
		first, _, _ := strings.Cut(textVal(routing, "error"), "\n")
		if first = strings.TrimSpace(first); first == "" && wanted {
			first = "Routing stopped."
		}
		if first != "" {
			return first, "down"
		}
	}
	if usageErr := textVal(state, "usageError"); usageErr != "" {
		if strings.HasPrefix(usageErr, "Corrupt usage history") {
			return "Saved data use was damaged and reset.", "info"
		}
		return "Can’t save data use right now.", "info"
	}
	return "", ""
}

// flyoutApps returns the three busiest visible apps, those moving data first.
func flyoutApps(ctx flyoutContext, combining bool) []FlyoutApp {
	apps := []FlyoutApp{}
	for _, app := range ctx.apps {
		if flagVal(app, "hidden") {
			continue
		}
		rate := childMap(app, "rate")
		name := textVal(app, "name")
		if strings.TrimSpace(name) == "" {
			name = "App"
		}
		path := textVal(app, "path")
		identity := textVal(app, "identity")
		if identity == "" {
			identity = path
		}
		var choice *string
		if pinned, ok := hasStringVal(app, "line"); ok {
			if _, exists := ctx.names[pinned]; exists {
				choice = strPtr(pinned)
			}
		}
		if !combining && choice == nil && ctx.mainID != "" {
			choice = strPtr(ctx.mainID)
		}
		blocked := flagVal(app, "blocked")
		if blocked {
			choice = nil
		}
		down := numberVal(rate, "down")
		up := numberVal(rate, "up")
		speed, upload := "", ""
		if ctx.measuring {
			speed, upload = Rate(down), Rate(up)
		}
		key := textVal(app, "key")
		apps = append(apps, FlyoutApp{
			Name:       name,
			Path:       path,
			Identity:   identity,
			Key:        key,
			HasIcon:    flagVal(app, "hasIcon") && key != "",
			Choice:     choice,
			Blocked:    blocked,
			Speed:      speed,
			Upload:     upload,
			Limit:      flyoutLimit(childMap(app, "limit")),
			Score:      numberVal(app, "sortScore"),
			HasTraffic: down+up > 0,
			CanMove:    optionalFlag(app, "switchable", true) && identity != "",
			Initial:    firstGraphemeUpper(strings.TrimSpace(name)),
		})
	}

	anyTraffic := false
	for _, app := range apps {
		if app.HasTraffic {
			anyTraffic = true
			break
		}
	}
	if anyTraffic {
		filtered := apps[:0]
		for _, app := range apps {
			if app.HasTraffic {
				filtered = append(filtered, app)
			}
		}
		apps = filtered
	}
	sort.SliceStable(apps, func(i, j int) bool {
		a, b := apps[i], apps[j]
		if a.Score != b.Score {
			return b.Score < a.Score
		}
		if cmp := compareFold(a.Name, b.Name); cmp != 0 {
			return cmp < 0
		}
		return compareFold(a.Path, b.Path) < 0
	})
	if len(apps) > 3 {
		apps = apps[:3]
	}
	return apps
}

// flyoutLimit says what an app is held to, in the window's words, or nothing
// while its limit is off.
func flyoutLimit(limit map[string]any) string {
	if !flagVal(limit, "on") {
		return ""
	}
	down, up := "", ""
	if rate := numberVal(limit, "down"); rate > 0 {
		down = limitRate(rate) + " down"
	}
	if rate := numberVal(limit, "up"); rate > 0 {
		up = limitRate(rate) + " up"
	}
	return "Limited to " + joinMidDot(down, up)
}

// limitRate matches ui/app.js limitParts: the number that was typed, not a
// reading rounded to three digits.
func limitRate(bytesPerSecond float64) string {
	megabytes := roundAwayFromZero(bytesPerSecond*100/byteMB) / 100
	if bytesPerSecond >= 1000*1024 && roundAwayFromZero(megabytes*byteMB) == bytesPerSecond {
		return strconv.FormatFloat(megabytes, 'f', -1, 64) + " MB/s"
	}
	return strconv.FormatFloat(roundAwayFromZero(bytesPerSecond*10/1024)/10, 'f', -1, 64) + " KB/s"
}

func isVirtualLine(line map[string]any) bool {
	return flagVal(line, "vpn") || childMap(line, "proxy") != nil
}

// flyoutLineIcon matches ui/app.js lineIcon.
func flyoutLineIcon(line map[string]any) string {
	switch {
	case flagVal(line, "vpn"):
		return "vpn"
	case childMap(line, "proxy") != nil:
		return "proxy"
	}
	switch kind := textVal(line, "kind"); kind {
	case "wired", "wifi", "phone":
		return kind
	case "dialup": // over the cable to a modem
		return "wired"
	}
	return "other"
}

func buildFlyoutLine(line map[string]any, index, count int, ctx flyoutContext) FlyoutLine {
	health, tone := LineHealth(line, ctx.routingOn)
	id := textVal(line, "id")
	name := LineLabel(line, index)
	proxyMap := childMap(line, "proxy")
	where := joinMidDot(textVal(line, "alias"), textVal(line, "ssid"))
	if proxyMap != nil {
		where = textVal(proxyMap, "server")
	} else if sameAlnumFold(where, name) {
		where = ""
	}

	isMain := index == 0 && count > 1
	if v, ok := line["main"].(bool); ok {
		isMain = v && count > 1
	}
	row := FlyoutLine{
		ID:            id,
		Name:          name,
		Color:         index % PaletteSize,
		Icon:          flyoutLineIcon(line),
		Main:          isMain,
		VPN:           flagVal(line, "vpn"),
		ProxyProtocol: strings.ToUpper(textVal(proxyMap, "protocol")),
		Blocked:       flagVal(line, "blocked"),
		Health:        health,
		Tone:          tone,
		Healthy:       tone == "ok",
		Speed:         "—",
	}
	if target, ok := hasStringVal(line, "target"); ok && ctx.routingOn && target != id {
		row.StandIn = ctx.names[target]
	}

	// A line that doesn't work and carries nothing shows a dash, not a speed of 0.
	if rate := childMap(line, "rate"); ctx.routingOn && rate != nil {
		down := numberVal(rate, "down")
		upRate := numberVal(rate, "up")
		up := flagVal(line, "connected") && textVal(line, "problem") == ""
		if up || down > 0 || upRate > 0 {
			row.Speed, row.Upload = Rate(down), Rate(upRate)
		}
	}

	// Under the name, the cap while the line carries its own apps or has used
	// it up; else what its apps do instead, under the row.
	capObj := childMap(line, "cap")
	used := numberVal(childMap(line, "usage"), "bytes")
	exhausted := flagVal(line, "exhausted")
	note := flyoutLineNote(line, row.StandIn, ctx, false)
	showCap := capObj != nil && (exhausted || row.StandIn == "")
	switch {
	case showCap:
		row.Usage = capShort(used, numberVal(capObj, "bytes"))
	case flagVal(line, "metered") && note == "":
		row.Usage = FormatData(used) + " used"
	}
	if !showCap {
		row.Note = note
	}

	usageWithPeriod := ""
	if capObj != nil {
		period := " this month"
		if textVal(capObj, "period") == "day" {
			period = " today"
		}
		usageWithPeriod = FormatData(used) + " of " + FormatData(numberVal(capObj, "bytes")) + period
	} else if flagVal(line, "metered") {
		usageWithPeriod = FormatData(used) + " used"
	}
	// Which line it is, how it does, then what its apps do.
	row.Tip = joinMidDot(name, where)
	for _, more := range []string{joinMidDot(usageWithPeriod, health), flyoutLineNote(line, row.StandIn, ctx, true)} {
		if more != "" {
			row.Tip += "\n" + more
		}
	}
	return row
}

// flyoutLineNote matches ui/app.js lineNote: where a line's apps went, or
// what a VPN or proxy line carries. The row's short form leaves out the
// "until": the health beside it already says why.
func flyoutLineNote(line map[string]any, standIn string, ctx flyoutContext, long bool) string {
	if !ctx.routingOn {
		return ""
	}
	exhausted := flagVal(line, "exhausted")
	blocked := flagVal(line, "blocked")
	switch {
	case standIn != "" && !long:
		return "Its apps use the " + standIn
	case standIn != "" && exhausted:
		return "Its apps use the " + standIn + " until the cap resets"
	case exhausted && blocked:
		return "Its apps are paused until the cap resets"
	case exhausted && flagVal(line, "main"):
		return "Still in use: no other line can take over"
	case standIn != "":
		return "Its apps use the " + standIn + " until it’s back"
	}
	if !isVirtualLine(line) {
		return ""
	}
	if blocked && !exhausted {
		switch count := flyoutBlockedApps(line, ctx); count {
		case 0:
			return "Apps blocked"
		case 1:
			return "1 app blocked"
		default:
			return fmt.Sprintf("%d apps blocked", count)
		}
	}
	if flagVal(line, "vpn") {
		if onlyChosen, ok := line["onlyChosen"].(bool); ok && !onlyChosen {
			return "All apps unless put on a line"
		}
		return "Only apps you choose"
	}
	return textVal(childMap(line, "proxy"), "server")
}

// flyoutBlockedApps counts the apps that belong on a line, so wait while it
// is off: ui/app.js blockedAppsCount.
func flyoutBlockedApps(line map[string]any, ctx flyoutContext) int {
	id := textVal(line, "id")
	count := 0
	for _, app := range ctx.apps {
		pinned := ""
		if candidate, ok := hasStringVal(app, "line"); ok {
			if _, exists := ctx.names[candidate]; exists {
				pinned = candidate
			}
		}
		if pinned == "" && ctx.sharing {
			continue
		}
		home := pinned
		if home == "" {
			home = ctx.mainID
		}
		if home == id {
			count++
		}
	}
	return count
}

// capShort matches ui/app.js capShort: "7.9 of 10 GB", the unit once when
// both amounts share it.
func capShort(used, capBytes float64) string {
	usedText := FormatData(used)
	capText := FormatData(capBytes)
	usedNumber, usedUnit, _ := strings.Cut(usedText, " ")
	_, capUnit, _ := strings.Cut(capText, " ")
	if usedUnit == capUnit {
		return usedNumber + " of " + capText
	}
	return usedText + " of " + capText
}

func joinMidDot(first, second string) string {
	if first == "" {
		return second
	}
	if second == "" {
		return first
	}
	return first + " · " + second
}

// FormatData formats byte counters matching ui/app.js formatData.
func FormatData(bytes float64) string {
	if !(bytes >= byteMB) {
		if bytes > 0 {
			return "<1 MB"
		}
		return "0 MB"
	}
	if bytes < byteGB {
		return fmt.Sprintf("%.0f MB", roundAwayFromZero(bytes/byteMB))
	}
	gigabytes := bytes / byteGB
	if gigabytes >= 100 {
		return fmt.Sprintf("%.0f GB", roundAwayFromZero(gigabytes))
	}
	rounded := roundAwayFromZero(gigabytes*10) / 10
	s := fmt.Sprintf("%.1f", rounded)
	s = strings.TrimSuffix(s, ".0")
	return s + " GB"
}

func computeFlyoutHealth(view *FlyoutView, status string, lines []FlyoutLine, linux bool) {
	view.HealthTone = "dim"
	if status != "on" {
		instead := "Windows' connection"
		if linux {
			instead = "your normal connection"
		}
		switch status {
		case "starting":
			view.Health = "Routing is starting…"
		case "stopping":
			view.Health = "Routing is turning off…"
		case "error":
			view.Health = "Routing stopped · apps use " + instead
			view.HealthTone = "error"
		default:
			view.Health = "Routing is off · apps use " + instead
		}
		return
	}
	if len(lines) == 0 {
		view.HealthTone = "warning"
		view.Health = "No line is set up"
		return
	}
	var problems []int
	firstHealthy := -1
	for i, l := range lines {
		if !l.Healthy {
			problems = append(problems, i)
		} else if firstHealthy < 0 {
			firstHealthy = i
		}
	}
	working := len(lines) - len(problems)
	if len(problems) == 0 {
		view.HealthTone = "ok"
		hasVirtual := false
		for _, l := range lines {
			if l.VPN || l.ProxyProtocol != "" {
				hasVirtual = true
				break
			}
		}
		if hasVirtual && len(lines) >= 2 {
			view.Health = fmt.Sprintf("%d lines healthy", len(lines))
			return
		}
		switch len(lines) {
		case 1:
			view.Health = lines[0].Name + " reaches the internet"
		case 2:
			view.Health = "Both lines reach the internet"
		default:
			view.Health = fmt.Sprintf("All %d lines reach the internet", len(lines))
		}
		return
	}
	if working == 0 {
		view.HealthTone = "error"
	} else {
		view.HealthTone = "warning"
	}
	if len(problems) == 1 {
		idx := problems[0]
		line := lines[idx]
		moved := ""
		if line.StandIn != "" {
			if line.Main || idx == 0 {
				moved = " · apps use the " + line.StandIn
			} else {
				moved = " · its apps use the " + line.StandIn
			}
		} else if line.Blocked {
			moved = " · apps blocked"
		}
		healthWord := strings.TrimRight(LowerFirst(line.Health), "…")
		view.Health = line.Name + ": " + healthWord + moved
		return
	}
	switch working {
	case 0:
		view.Health = "No line reaches the internet"
	case 1:
		view.Health = "Only the " + lines[firstHealthy].Name + " reaches the internet"
	default:
		view.Health = fmt.Sprintf("%d of %d lines reach the internet", working, len(lines))
	}
}

func strPtr(s string) *string { return &s }

func sameAlnumFold(a, b string) bool {
	ca := compactAlnumLower(a)
	return ca != "" && ca == compactAlnumLower(b)
}

func compactAlnumLower(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func firstGraphemeUpper(s string) string {
	if s == "" {
		return ""
	}
	r, _ := utf8.DecodeRuneInString(s)
	return strings.ToUpper(string(r))
}

func compareFold(a, b string) int {
	la := strings.ToLower(a)
	lb := strings.ToLower(b)
	if la < lb {
		return -1
	}
	if la > lb {
		return 1
	}
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}
