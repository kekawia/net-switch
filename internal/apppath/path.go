// Package apppath keeps control and engine path identity in agreement.
package apppath

import (
	"github.com/kekawia/net-switch/internal/jsvalue"
	"regexp"
	"strings"
)

const (
	version    = `[0-9]+(?:\.[0-9]+)+`
	versionRev = version + `-[0-9]+`
	buildHash  = `[0-9a-fA-F]{8,64}`
)

var folder = regexp.MustCompile(`(?i)^(app-|v)?(` + version + `)$`)
var folderRev = regexp.MustCompile(`(?i)^(app-|v)?(` + versionRev + `)$`)
var hashFolder = regexp.MustCompile(`^` + buildHash + `$`)
var store = regexp.MustCompile(`(?i)^([^_]+)_(` + version + `)(_(?:x64|x86|arm64|arm|neutral)__[^_]+)$`)

type Rules struct {
	Separator, RegexFlags, VersionPattern string
	FoldCase                              func(string) string
	VersionFolder                         func(string) (before, after string, ok bool)
}

var Windows = Rules{
	Separator: `\`, RegexFlags: `(?i)`, VersionPattern: version,
	FoldCase: jsvalue.Lower,
	VersionFolder: func(s string) (string, string, bool) {
		if m := folder.FindStringSubmatch(s); m != nil {
			return m[1], "", true
		}
		if m := store.FindStringSubmatch(s); m != nil {
			return m[1] + "_", m[3], true
		}
		return "", "", false
	},
}

// Linux paths are case-sensitive. Package identities (Flatpak, Snap and
// registered AppImage names) take precedence over this path fallback.
var Linux = Rules{
	Separator: "/", VersionPattern: version,
	FoldCase: func(s string) string { return s },
	VersionFolder: func(s string) (string, string, bool) {
		if m := folder.FindStringSubmatch(s); m != nil {
			return m[1], "", true
		}
		return "", "", false
	},
}

func parts(s string, rules Rules, pattern bool) string {
	segments := strings.Split(s, rules.Separator)
	prevVersion := false
	for i, segment := range segments {
		before, after, middlePat, variable := segment, "", "", false
		isVersion := false
		if i < len(segments)-1 {
			if a, b, ok := rules.VersionFolder(segment); ok {
				before, after, middlePat, variable = a, b, rules.VersionPattern, true
				isVersion = true
			} else if m := folderRev.FindStringSubmatch(segment); m != nil {
				before, after, middlePat, variable = m[1], "", versionRev, true
				isVersion = true
			} else if prevVersion && hashFolder.MatchString(segment) {
				before, after, middlePat, variable = "", "", buildHash, true
			}
		}
		prevVersion = isVersion
		middle := ""
		if variable {
			middle = "*"
			if pattern {
				middle = middlePat
			}
		}
		if pattern {
			before, after = regexp.QuoteMeta(before), regexp.QuoteMeta(after)
		}
		segments[i] = before + middle + after
	}
	separator := rules.Separator
	if pattern {
		separator = regexp.QuoteMeta(separator)
	}
	return strings.Join(segments, separator)
}

func Normalize(s string, rules Rules) string { return rules.FoldCase(parts(s, rules, false)) }
func Pattern(s string, rules Rules) string {
	return rules.RegexFlags + "^" + parts(s, rules, true) + "$"
}
func KeyWith(s string, rules Rules) string {
	if s == "" {
		return "unknown"
	}
	if rules.Separator == "" {
		rules = Windows
	}
	return Normalize(s, rules)
}
func Key(s string) string { return KeyWith(s, Windows) }
