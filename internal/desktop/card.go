package desktop

import "strings"

// Card is what the card over the Windows tray icon says while the mouse rests
// on it: how routing goes and the lines' speeds, or only words without them.
type Card struct {
	Title string
	Text  string // under the title of a card without rows
	// Beside the title: how routing goes, and the tone of its light, as in
	// FlyoutLine.
	Status  string
	Tone    string
	Routing bool
	Rows    []CardRow
}

// CardRow is one line and its speeds, or all lines together.
type CardRow struct {
	Name string
	// The line's picture, as in FlyoutLine, and its color. All lines together
	// have no picture, and the colors of the lines they are.
	Icon   string
	Colors []int
	// "68 KB/s", or "" where nothing passes.
	Down string
	Up   string
	// Under the name: what is wrong with the line, with the tone of its light,
	// or that the total has a VPN's or a proxy's speed in it already.
	Note string
	Tone string
}

// CardFromView builds the card from what the icon shows, so both say the same.
func CardFromView(view TrayView) Card {
	// Every status begins like this while Net Switch answers (trayStatuses).
	status, answers := strings.CutPrefix(view.Status, "Net Switch: ")
	switch {
	case !answers:
		return Card{Title: view.Status, Text: view.Hint}
	case len(view.Lines) == 0:
		return Card{Title: "Net Switch", Text: "No line is set up yet."}
	}
	down, up, counted := totalSpeed(view)
	total := CardRow{Name: "All lines"}
	if counted > 0 {
		total.Down, total.Up = Rate(down), Rate(up)
	}
	rows := make([]CardRow, 0, len(view.Lines))
	for _, line := range view.Lines {
		row := CardRow{Name: line.Label, Icon: line.Icon, Colors: []int{line.Color}}
		if line.carries() {
			row.Down, row.Up = Rate(line.Down), Rate(line.Up)
		}
		if line.Problem != "" {
			row.Note, row.Tone = line.Problem, line.Tone
		} else if line.virtual() && row.Down != "" && counted > 0 {
			row.Note = "Included above"
		}
		if !line.virtual() {
			total.Colors = append(total.Colors, line.Color)
		}
		rows = append(rows, row)
	}
	if len(rows) > 1 {
		rows = append([]CardRow{total}, rows...)
	}
	status = strings.ToUpper(status[:1]) + status[1:]
	return Card{Title: "Net Switch", Status: status, Tone: view.Tone, Routing: view.Routing, Rows: rows}
}

// virtual reports whether a line goes over another one: a VPN or a proxy.
func (l LineView) virtual() bool {
	return l.Icon == "vpn" || l.Icon == "proxy"
}

// carries reports whether a line has speeds to show. One that doesn't work and
// carries nothing has none, instead of a speed of 0. Neither has an adapter
// whose traffic belongs to another line (countsInTotal).
func (l LineView) carries() bool {
	if !l.Measured || !l.Counted && !l.virtual() {
		return false
	}
	return l.Problem == "" || l.Down > 0 || l.Up > 0
}
