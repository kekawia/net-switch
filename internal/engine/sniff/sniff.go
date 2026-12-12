// Package sniff reads the site name an app gives in the first message it sends
// on a connection: the server name in a TLS ClientHello, the Host line of a
// plain HTTP request, or the ClientHello inside QUIC's Initial packets.
//
// Apps reach download networks through addresses that change with every DNS
// answer, so a rule for a site can only be matched by the name the app itself
// sends. The readers only look; they never change or hold the bytes, and they
// stop at a fixed size so a slow or hostile sender cannot grow them.
package sniff

import (
	"bytes"
	"net/netip"
	"strings"
	"time"
)

// FirstMessageWait bounds how long an app's first message may take before its
// line is chosen without a name. Apps that wait for the server to speak first
// (SSH, mail) pay it once per connection, and only when a rule needs a name.
const FirstMessageWait = 300 * time.Millisecond

// Status says how far a first message has been read.
type Status uint8

const (
	// More means the bytes so far begin a message that may still name a site.
	More Status = iota
	// Named means the message names the site returned beside it.
	Named
	// Unnamed means the message names no site, or is not one this package
	// reads. The connection goes on as if no name rule applied.
	Unnamed
)

// MaxFirstMessage bounds the bytes held while a first message arrives. A
// ClientHello with a post-quantum key share is about 1.8 KB; HTTP request
// lines and headers before Host are rarely longer than a few KB.
const MaxFirstMessage = 16 << 10

// Stream reads the first bytes an app sent on a TCP connection. Called again
// with more bytes appended, it reads from the start each time.
func Stream(b []byte) (string, Status) {
	if len(b) == 0 {
		return "", More
	}
	if b[0] == recordHandshake {
		return tlsRecords(b)
	}
	return httpRequest(b)
}

// CleanName returns a host name in the form rules use: ASCII, lower case, no
// trailing dot, each label 1 to 63 letters, digits, hyphens or underscores. An
// address written as a name is refused: rules match addresses directly.
func CleanName(s string) (string, bool) {
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 {
		return "", false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "", false
	}
	out := make([]byte, len(s))
	label := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z':
			c += 'a' - 'A'
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
		case c == '.':
			if label == 0 {
				return "", false
			}
			label = 0
			out[i] = c
			continue
		default:
			return "", false
		}
		if label++; label > 63 {
			return "", false
		}
		out[i] = c
	}
	if label == 0 {
		return "", false
	}
	return string(out), true
}

var httpMethods = [...]string{"GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "}

// httpRequest reads the Host line of an HTTP/1.x request.
func httpRequest(b []byte) (string, Status) {
	method := false
	for _, m := range httpMethods {
		if bytes.HasPrefix(b, []byte(m)) {
			method = true
			break
		}
		if len(b) < len(m) && strings.HasPrefix(m, string(b)) {
			return "", More
		}
	}
	if !method {
		return "", Unnamed
	}
	// Skip the request line, then read header lines until the blank one.
	rest := b
	first := true
	for {
		end := bytes.IndexByte(rest, '\n')
		if end < 0 {
			return "", More
		}
		line := bytes.TrimSuffix(rest[:end], []byte{'\r'})
		rest = rest[end+1:]
		if first {
			first = false
			continue
		}
		if len(line) == 0 {
			return "", Unnamed
		}
		colon := bytes.IndexByte(line, ':')
		if colon < 0 || !strings.EqualFold(string(line[:colon]), "host") {
			continue
		}
		host := string(bytes.TrimSpace(line[colon+1:]))
		if strings.HasPrefix(host, "[") {
			return "", Unnamed
		}
		if i := strings.LastIndexByte(host, ':'); i >= 0 && digits(host[i+1:]) {
			host = host[:i]
		}
		if name, ok := CleanName(host); ok {
			return name, Named
		}
		return "", Unnamed
	}
}

func digits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
