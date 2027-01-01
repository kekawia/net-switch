package desktop

// SpeedsFromView returns the upload and the download of all lines together, for
// the taskbar: dashes when no line has a speed to add up, because a 0 would say
// that nothing is using the internet.
func SpeedsFromView(view TrayView) (up, down string) {
	d, u, lines := totalSpeed(view)
	if lines == 0 {
		return "\u2013", "\u2013"
	}
	return Rate(u), Rate(d)
}

// countsInTotal reports whether a line has a speed that no other line counts
// as well. What a VPN or a proxy carries goes over one of the other lines. And
// what passes an adapter without an address or a route belongs to a connection
// on top of it, such as PPPoE over the cable, which can be a line itself. (With
// both the cable and PPPoE over it working, both count: Windows doesn't say
// which adapter a dialled connection uses.)
func countsInTotal(line map[string]any) bool {
	if childMap(line, "rate") == nil || isVirtualLine(line) {
		return false
	}
	switch textVal(line, "problem") {
	case "no address", "no default route":
		return false
	}
	return true
}

// totalSpeed adds up the speeds and says how many lines it added.
func totalSpeed(view TrayView) (down, up float64, lines int) {
	for _, line := range view.Lines {
		if line.Counted {
			down += line.Down
			up += line.Up
			lines++
		}
	}
	return down, up, lines
}
